package client_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/client"
	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
)

var testImage = "sha256:" + strings.Repeat("ab", 32)

func testGrant() grant.Grant {
	return grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src", "/workspace/tmp"},
		DenyPatterns:  []string{"**/.yaah/**"},
		Egress:        grant.EgressDenyAll,
		Limits: grant.Limits{
			MaxFileBytes:   1 << 20,
			MaxOutputBytes: 64 * 1024,
		},
		ImageDigest: testImage,
		TTLNanos:    int64(10 * time.Minute),
	}
}

func startFakeTCPServer(t *testing.T) (string, *grpc.Server) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unary, stream := yateproto.AllowlistInterceptors()
	gs := grpc.NewServer(grpc.UnaryInterceptor(unary), grpc.StreamInterceptor(stream))
	yateproto.RegisterYateServer(gs, server.NewService(server.NewFakeDriver(testImage)))
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop(); _ = lis.Close() })
	return lis.Addr().String(), gs
}

func newClient(t *testing.T) *client.Client {
	t.Helper()
	addr, _ := startFakeTCPServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cli, err := client.Dial(ctx, addr, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	if err := cli.Open(t.Context(), testGrant()); err != nil {
		t.Fatal(err)
	}
	if err := cli.Create(t.Context()); err != nil {
		t.Fatal(err)
	}
	return cli
}

func TestWorkspaceContractRoundTrip(t *testing.T) {
	cli := newClient(t)
	ctx := t.Context()

	if cli.Local() {
		t.Error("Local() must be false")
	}
	if sh, flag := cli.Shell(); sh != "sh" || flag != "-c" {
		t.Errorf("Shell() = (%q, %q)", sh, flag)
	}
	if got := cli.Join("a", "b", "c.txt"); got != "a/b/c.txt" {
		t.Errorf("Join = %q", got)
	}
	p, err := cli.ResolvePath("src/a.txt")
	if err != nil || p != "/workspace/src/a.txt" {
		t.Fatalf("ResolvePath = %q, %v", p, err)
	}
	if _, err := cli.ResolvePath("../escape"); err == nil {
		t.Fatal("ResolvePath allowed escape")
	}
	if wp, err := cli.ResolveWritePath("src/a.txt"); err != nil || wp != p {
		t.Errorf("ResolveWritePath = %q, %v", wp, err)
	}

	// MkdirAll, WriteFile, ReadFile, Append, ReadRange, Stat, Lstat, ReadDir.
	if err := cli.MkdirAll(ctx, "/workspace/src/pkg/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(ctx, "/workspace/src/pkg/hello.txt", []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := cli.Append(ctx, "/workspace/src/pkg/hello.txt", []byte(" world"), 0o640); err != nil {
		t.Fatal(err)
	}
	data, err := cli.ReadFile(ctx, "/workspace/src/pkg/hello.txt")
	if err != nil || string(data) != "hello world" {
		t.Fatalf("ReadFile = %q, %v", data, err)
	}
	rng, err := cli.ReadRange(ctx, "/workspace/src/pkg/hello.txt", 6, 5)
	if err != nil || string(rng) != "world" {
		t.Fatalf("ReadRange = %q, %v", rng, err)
	}
	fi, err := cli.Stat(ctx, "/workspace/src/pkg/hello.txt")
	if err != nil || fi.Size() != 11 || fi.Mode().Perm() != 0o640 || fi.IsDir() {
		t.Fatalf("Stat = %+v, %v", fi, err)
	}
	if _, err := cli.Lstat(ctx, "/workspace/src/pkg"); err != nil {
		t.Fatal(err)
	}
	entries, err := cli.ReadDir(ctx, "/workspace/src/pkg")
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir = %d entries, %v", len(entries), err)
	}
	// Move, Copy, Remove, RemoveAll.
	if err := cli.Copy(ctx, "/workspace/src/pkg/hello.txt", "/workspace/tmp/copy.txt"); err != nil {
		t.Fatal(err)
	}
	if err := cli.Move(ctx, "/workspace/tmp/copy.txt", "/workspace/tmp/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if err := cli.Remove(ctx, "/workspace/tmp/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ReadFile(ctx, "/workspace/tmp/moved.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file error = %v, want fs.ErrNotExist", err)
	}
	if err := cli.RemoveAll(ctx, "/workspace/src/pkg/sub"); err != nil {
		t.Fatal(err)
	}
}

func TestExecRoundTripAndExitCodes(t *testing.T) {
	cli := newClient(t)
	ctx := t.Context()

	res, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "echo hi"}})
	if err != nil || res.ExitCode != 0 || res.Stdout != "hi\n" {
		t.Fatalf("Exec = %+v, %v", res, err)
	}
	// Non-zero exit returns an "exit status N" error and preserves ExitCode.
	res, err = cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "exit 3"}})
	if err == nil || err.Error() != "exit status 3" || res.ExitCode != 3 {
		t.Fatalf("non-zero Exec = %+v, %v", res, err)
	}
	// Stdin streaming round trip.
	res, err = cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "cat -"}, Stdin: []byte("payload")})
	if err != nil || !strings.Contains(res.Stdout, "payload") {
		t.Fatalf("stdin Exec = %+v, %v", res, err)
	}
}

func TestStreamingExecCancellation(t *testing.T) {
	cli := newClient(t)
	// Use a sleep so cancellation interrupts a still-running command.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "sleep 30"}})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled Exec returned nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled Exec did not return promptly")
	}
}

func TestBootstrapAndSealedDelta(t *testing.T) {
	cli := newClient(t)
	ctx := t.Context()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "src/seed.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("seed"))
	_ = tw.Close()

	digest, err := cli.Bootstrap(ctx, &buf)
	if err != nil || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("Bootstrap = %q, %v", digest, err)
	}
	got, err := cli.ReadFile(ctx, "/workspace/src/seed.txt")
	if err != nil || string(got) != "seed" {
		t.Fatalf("read bootstrapped file = %q, %v", got, err)
	}
	base, err := cli.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(ctx, "/workspace/src/out.txt", []byte("post"), 0o644); err != nil {
		t.Fatal(err)
	}
	diff, err := cli.DiffSinceBaseline(ctx, base, 100)
	if err != nil || len(diff.Delta.Entries) != 1 {
		t.Fatalf("DiffSinceBaseline = %+v, %v", diff, err)
	}
	sealed, err := cli.Seal(ctx, base)
	if err != nil || sealed.BaseImageDigest == "" || sealed.PostImageDigest == "" {
		t.Fatalf("Seal = %+v, %v", sealed, err)
	}
	prev, err := cli.ApplyOut(ctx, sealed, true, []string{"/workspace/src/out.txt"})
	if err != nil || len(prev.Allowed) != 1 {
		t.Fatalf("ApplyOut preview = %+v, %v", prev, err)
	}
}

func TestLifecycleAndDoctorCalls(t *testing.T) {
	addr, _ := startFakeTCPServer(t)
	cli, err := client.Dial(t.Context(), addr, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	v, err := cli.Version(t.Context())
	if err != nil || v.ProtocolVersion != yateproto.ProtocolVersion {
		t.Fatalf("Version = %+v, %v", v, err)
	}
	p, err := cli.Probe(t.Context(), testImage)
	if err != nil || p.EnforcementEvidence != "ContainContained" {
		t.Fatalf("Probe = %+v, %v", p, err)
	}
	if err := cli.Open(t.Context(), testGrant()); err != nil {
		t.Fatal(err)
	}
	for _, op := range []func(context.Context) (*yateproto.WorldHandle, error){cli.Pause, cli.Resume, cli.Checkpoint, cli.Reclaim} {
		if _, err := op(t.Context()); err != nil {
			t.Fatalf("world op: %v", err)
		}
	}
	if _, err := cli.Capabilities(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := cli.Destroy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ReadFile(t.Context(), "/workspace/src/seed.txt"); err == nil {
		t.Fatal("read after Destroy succeeded")
	}
}
