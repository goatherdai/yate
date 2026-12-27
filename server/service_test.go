package server_test

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

var testImageDigest = "sha256:" + strings.Repeat("ab", 32)

func validGrant() grant.Grant {
	return grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src", "/workspace/tmp"},
		DenyPatterns:  []string{"**/.yaah/**", "*.secret"},
		Egress:        grant.EgressDenyAll,
		Limits: grant.Limits{
			MemoryBytes:    1 << 30,
			Pids:           128,
			MaxOutputBytes: 4096,
			MaxFileBytes:   1 << 20,
			MaxExecSeconds: 30,
		},
		ImageDigest: testImageDigest,
		TTLNanos:    int64(10 * time.Minute),
	}
}

func startService(t *testing.T, svc *server.Service) yateproto.YateClient {
	t.Helper()
	unary, stream := yateproto.AllowlistInterceptors()
	lis := bufconn.Listen(1 << 20)
	grpcServer := grpc.NewServer(grpc.UnaryInterceptor(unary), grpc.StreamInterceptor(stream))
	yateproto.RegisterYateServer(grpcServer, svc)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(func() { grpcServer.Stop(); _ = lis.Close() })

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return yateproto.NewYateClient(conn)
}

func openSession(t *testing.T, cli yateproto.YateClient, g grant.Grant) (*yateproto.Auth, *yateproto.OpenResponse) {
	t.Helper()
	resp, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	return &yateproto.Auth{
		SessionId: resp.SessionId,
		Token:     resp.CapabilityToken,
		GrantHash: resp.GrantHash,
	}, resp
}

func TestVersionAndProbe(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	v, err := cli.Version(t.Context(), &yateproto.VersionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if v.ProtocolVersion != yateproto.ProtocolVersion || len(v.Methods) == 0 {
		t.Fatalf("unexpected Version response: %+v", v)
	}
	p, err := cli.Probe(t.Context(), &yateproto.ProbeRequest{ImageDigest: testImageDigest})
	if err != nil {
		t.Fatal(err)
	}
	if p.EnforcementEvidence != yateproto.EnforcementEvidence || p.ImageDigest != testImageDigest {
		t.Fatalf("unexpected Probe response: %+v", p)
	}
	if _, err := cli.Probe(t.Context(), &yateproto.ProbeRequest{ImageDigest: "sha256:" + strings.Repeat("00", 32)}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("wrong image accepted: %v", err)
	}
}

func TestGrantHashAndRevocation(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, opened := openSession(t, cli, validGrant())
	wantHash, err := validGrant().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if opened.GrantHash != wantHash {
		t.Fatalf("grant hash = %q, want %q", opened.GrantHash, wantHash)
	}

	// Swapping the grant hash mid-session fails.
	swapped := &yateproto.Auth{
		SessionId: auth.SessionId,
		Token:     auth.Token,
		GrantHash: "sha256:" + strings.Repeat("ff", 32),
	}
	if _, err := cli.ReadFile(t.Context(), &yateproto.ReadFileRequest{Auth: swapped, Path: "/workspace/src/a"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("swapped grant hash: %v, want PermissionDenied", err)
	}

	// Revocation kills all subsequent RPCs in one round trip.
	if _, err := cli.Destroy(t.Context(), &yateproto.DestroyRequest{Auth: auth}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("after destroy: %v, want Unauthenticated", err)
	}
}

func TestTTLFailClosed(t *testing.T) {
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	now := time.Now()
	svc.SetClock(func() time.Time { return now })
	cli := startService(t, svc)
	auth, _ := openSession(t, cli, validGrant())
	now = now.Add(11 * time.Minute)
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired session: %v, want Unauthenticated", err)
	}
}

func TestFileOperationsAndGuards(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, _ := openSession(t, cli, validGrant())
	if _, err := cli.Create(t.Context(), &yateproto.CreateRequest{Auth: auth}); err != nil {
		t.Fatal(err)
	}

	path := "/workspace/src/hello.txt"
	if _, err := cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{
		Auth: auth, Path: path, Data: []byte("hello "), Perm: 0o644,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Append(t.Context(), &yateproto.AppendRequest{
		Auth: auth, Path: path, Data: []byte("world"), Perm: 0o644,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := cli.ReadFile(t.Context(), &yateproto.ReadFileRequest{Auth: auth, Path: path})
	if err != nil || string(got.Data) != "hello world" {
		t.Fatalf("ReadFile = %q, %v", got.Data, err)
	}
	rng, err := cli.ReadRange(t.Context(), &yateproto.ReadRangeRequest{Auth: auth, Path: path, Offset: 6, Length: 5})
	if err != nil || string(rng.Data) != "world" {
		t.Fatalf("ReadRange = %q, %v", rng.Data, err)
	}
	st, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: auth, Path: path})
	if err != nil || st.Info.Size != 11 {
		t.Fatalf("Stat = %+v, %v", st.Info, err)
	}
	entries, err := cli.ReadDir(t.Context(), &yateproto.ReadDirRequest{Auth: auth, Path: "/workspace/src"})
	if err != nil || len(entries.Entries) != 1 || entries.Entries[0].Name != "hello.txt" {
		t.Fatalf("ReadDir = %+v, %v", entries, err)
	}
	if _, err := cli.Copy(t.Context(), &yateproto.CopyRequest{Auth: auth, Src: path, Dst: "/workspace/src/copy.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Move(t.Context(), &yateproto.MoveRequest{Auth: auth, Src: "/workspace/src/copy.txt", Dst: "/workspace/src/moved.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Remove(t.Context(), &yateproto.RemoveRequest{Auth: auth, Path: "/workspace/src/moved.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.MkdirAll(t.Context(), &yateproto.MkdirAllRequest{Auth: auth, Path: "/workspace/tmp/nested", Perm: 0o755}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.RemoveAll(t.Context(), &yateproto.RemoveAllRequest{Auth: auth, Path: "/workspace/tmp/nested"}); err != nil {
		t.Fatal(err)
	}

	denied := []struct{ name, path string }{
		{"outside root", "/etc/passwd"},
		{"traversal", "/workspace/src/../etc/passwd"},
		{"read-only subtree", "/workspace/docs/readme.md"},
		{"denied pattern", "/workspace/src/.yaah/config.yaml"},
		{"denied glob", "/workspace/src/token.secret"},
	}
	for _, tc := range denied {
		_, err := cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{Auth: auth, Path: tc.path, Data: []byte("x")})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: WriteFile(%q) = %v, want PermissionDenied", tc.name, tc.path, err)
		}
	}
	if _, err := cli.RemoveAll(t.Context(), &yateproto.RemoveAllRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("RemoveAll(root) = %v, want PermissionDenied", err)
	}
}

func TestExecStreamingAndCaps(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, _ := openSession(t, cli, validGrant())

	stream, err := cli.Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "sh", Args: []string{"-c", "echo hello"}, Cwd: "/workspace/src", SeparateStreams: true,
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	var out, errOut string
	code := -2
	for {
		frame, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch f := frame.Frame.(type) {
		case *yateproto.ExecServerFrame_Stdout:
			out += string(f.Stdout)
		case *yateproto.ExecServerFrame_Stderr:
			errOut += string(f.Stderr)
		case *yateproto.ExecServerFrame_ExitCode:
			code = int(f.ExitCode)
		case *yateproto.ExecServerFrame_Error:
			t.Fatalf("exec error frame: %s", f.Error)
		}
	}
	if code != 0 || out != "hello\n" || errOut != "" {
		t.Fatalf("exec result: code=%d stdout=%q stderr=%q", code, out, errOut)
	}

	// Non-zero exit code is returned as a frame, not a transport error.
	stream2, err := cli.Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = stream2.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}})
	_ = stream2.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "sh", Args: []string{"-c", "exit 7"},
	}}})
	_ = stream2.CloseSend()
	gotExit := -2
	for {
		frame, err := stream2.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if f, ok := frame.Frame.(*yateproto.ExecServerFrame_ExitCode); ok {
			gotExit = int(f.ExitCode)
		}
	}
	if gotExit != 7 {
		t.Fatalf("exit code = %d, want 7", gotExit)
	}

	// No raw command or OCI override.
	stream3, err := cli.Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = stream3.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}})
	_ = stream3.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "runc", Args: []string{"--privileged"},
	}}})
	if _, err := stream3.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("raw command accepted: %v", err)
	}
	_ = stream3.CloseSend()
}

func makeTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBootstrapCaptureDiffSealLifecycle(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, _ := openSession(t, cli, validGrant())

	bs, err := cli.Bootstrap(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := bs.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Auth{Auth: auth}}); err != nil {
		t.Fatal(err)
	}
	if err := bs.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Data{Data: makeTar(t, map[string]string{"src/base.txt": "base"})}}); err != nil {
		t.Fatal(err)
	}
	bresp, err := bs.CloseAndRecv()
	if err != nil || !strings.HasPrefix(bresp.StateDigest, "sha256:") {
		t.Fatalf("Bootstrap = %+v, %v", bresp, err)
	}
	cap1, err := cli.Capture(t.Context(), &yateproto.CaptureRequest{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{
		Auth: auth, Path: "/workspace/src/new.txt", Data: []byte("delta"), Perm: 0o644,
	}); err != nil {
		t.Fatal(err)
	}
	diff, err := cli.DiffSinceBaseline(t.Context(), &yateproto.DiffRequest{Auth: auth, State: cap1.State})
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Files) != 1 || diff.Files[0] != "/workspace/src/new.txt" {
		t.Fatalf("Diff files = %v", diff.Files)
	}
	if diff.Delta.BaseImageDigest == "" || diff.Delta.PostImageDigest == "" {
		t.Fatalf("sealed delta missing base/post images: %+v", diff.Delta)
	}
	seal, err := cli.Seal(t.Context(), &yateproto.SealRequest{Auth: auth})
	if err != nil || !strings.HasPrefix(seal.Delta.Digest, "sha256:") {
		t.Fatalf("Seal = %+v, %v", seal.Delta, err)
	}
	apply, err := cli.ApplyOut(t.Context(), &yateproto.ApplyOutRequest{
		Auth: auth, Delta: seal.Delta, DryRun: true,
		Paths: []string{"/workspace/src/new.txt", "/workspace/.yaah/config.yaml"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(apply.Allowed) != 1 || len(apply.Denied) != 1 {
		t.Fatalf("ApplyOut = %+v", apply)
	}

	// Retained-world primitives.
	for _, tc := range []struct {
		call func() (*yateproto.WorldResponse, error)
		want string
	}{
		{func() (*yateproto.WorldResponse, error) {
			return cli.Pause(t.Context(), &yateproto.WorldRequest{Auth: auth})
		}, "paused"},
		{func() (*yateproto.WorldResponse, error) {
			return cli.Resume(t.Context(), &yateproto.WorldRequest{Auth: auth})
		}, "active"},
		{func() (*yateproto.WorldResponse, error) {
			return cli.Checkpoint(t.Context(), &yateproto.WorldRequest{Auth: auth})
		}, "snapshotted"},
		{func() (*yateproto.WorldResponse, error) {
			return cli.Reclaim(t.Context(), &yateproto.WorldRequest{Auth: auth})
		}, "reclaimed"},
	} {
		resp, err := tc.call()
		if err != nil || resp.World.State != tc.want {
			t.Fatalf("world op = %+v, %v; want %q", resp, err, tc.want)
		}
	}
	caps, err := cli.Capabilities(t.Context(), &yateproto.CapabilitiesRequest{Auth: auth})
	if err != nil || caps.EnforcementEvidence != "ContainContained" {
		t.Fatalf("Capabilities = %+v, %v", caps, err)
	}
}

func TestFakeSymlinkEscapeRefused(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, _ := openSession(t, cli, validGrant())
	bs, err := cli.Bootstrap(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = bs.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Auth{Auth: auth}})
	_ = bs.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Data{Data: makeTar(t, map[string]string{"src/link": "outside"})}})
	// Construct a symlink bootstrap tar explicitly.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "src/link", Typeflag: tar.TypeSymlink, Linkname: "../../etc", Mode: 0o777})
	_ = tw.Close()
	bs2, _ := cli.Bootstrap(t.Context())
	_ = bs2.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Auth{Auth: auth}})
	_ = bs2.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Data{Data: buf.Bytes()}})
	if _, err := bs2.CloseAndRecv(); err != nil {
		// Either bootstrap refuses the symlink or reading through it must fail.
		t.Logf("bootstrap refused symlink: %v", err)
	}
	_ = bs.CloseSend()
	if _, err := cli.ReadFile(t.Context(), &yateproto.ReadFileRequest{Auth: auth, Path: "/workspace/src/link/passwd"}); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.NotFound {
		t.Fatalf("symlink escape: %v, want PermissionDenied/NotFound", err)
	}
}
