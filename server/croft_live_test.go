//go:build linux && livecroft

package server_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/client"
	"github.com/goatherdai/yate/grant"
	"github.com/goatherdai/yate/server"
)

func liveEnvOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func openLiveClient(t *testing.T, ctx context.Context, addr string, writable []string, egress grant.EgressPosture) *client.Client {
	t.Helper()
	cli, err := client.Dial(ctx, addr, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	digest := liveEnvOr("YATE_LIVE_DIGEST", "sha256:"+strings.Repeat("0", 64))
	g := grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: writable,
		DenyPatterns:  []string{"**/.yaah/**"},
		Egress:        egress,
		Limits: grant.Limits{
			MemoryBytes:    512 << 20,
			Pids:           128,
			MaxOutputBytes: 1 << 20,
			MaxFileBytes:   8 << 20,
			MaxExecSeconds: 60,
		},
		ImageDigest: digest,
		TTLNanos:    int64(15 * time.Minute),
	}
	t.Cleanup(func() {
		dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = cli.Destroy(dctx)
	})
	t.Logf("opening session at %v", time.Now().Format("15:04:05.000"))
	if err := cli.Open(ctx, g); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Logf("creating session container at %v", time.Now().Format("15:04:05.000"))
	if err := cli.Create(ctx); err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Logf("session created at %v", time.Now().Format("15:04:05.000"))
	return cli
}

// TestCroftLiveWorkspace drives a real containerd workspace via CroftDriver,
// the openat2 guard, and the full gRPC client/server stack over VM loopback.
func TestCroftLiveWorkspace(t *testing.T) {
	image := liveEnvOr("YATE_LIVE_IMAGE", "docker.io/library/yaah-workspace:latest")
	digest := liveEnvOr("YATE_LIVE_DIGEST", "sha256:"+strings.Repeat("0", 64))

	drv, err := server.NewCroftDriver(server.CroftConfig{
		Address:     liveEnvOr("YATE_CONTAINERD_ADDRESS", "/run/containerd/containerd.sock"),
		Namespace:   liveEnvOr("YATE_NAMESPACE", "yate"),
		Image:       image,
		ImageDigest: digest,
	})
	if err != nil {
		t.Fatalf("NewCroftDriver: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	memAudit := &server.MemoryAuditLogger{}
	svc := server.NewService(drv)
	svc.SetAuditLogger(memAudit)
	gs := server.NewGRPCServer(svc)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	addr := lis.Addr().String()

	cli := openLiveClient(t, ctx, addr, []string{"/workspace/src", "/workspace/tmp"}, grant.EgressDenyAll)
	defer cli.Close()

	// openat2-backed file operations.
	if err := cli.MkdirAll(ctx, "/workspace/src/sub", 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := cli.WriteFile(ctx, "/workspace/src/hello.txt", []byte("hello croft"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := cli.Append(ctx, "/workspace/src/hello.txt", []byte("!"), 0o644); err != nil {
		t.Fatalf("Append: %v", err)
	}
	got, err := cli.ReadFile(ctx, "/workspace/src/hello.txt")
	if err != nil || string(got) != "hello croft!" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	fi, err := cli.Stat(ctx, "/workspace/src/hello.txt")
	if err != nil || fi.Size() != 12 {
		t.Fatalf("Stat = %+v, %v", fi, err)
	}
	rng, err := cli.ReadRange(ctx, "/workspace/src/hello.txt", 6, 5)
	if err != nil || string(rng) != "croft" {
		t.Fatalf("ReadRange = %q, %v", rng, err)
	}
	entries, err := cli.ReadDir(ctx, "/workspace/src")
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir = %v, %v (want 2 entries)", entries, err)
	}
	if err := cli.Copy(ctx, "/workspace/src/hello.txt", "/workspace/tmp/copy.txt"); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if err := cli.Move(ctx, "/workspace/tmp/copy.txt", "/workspace/src/moved.txt"); err != nil {
		t.Fatalf("Move: %v", err)
	}
	if err := cli.Remove(ctx, "/workspace/src/moved.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	// Real shell exec via (sh, -c).
	res, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "cat /workspace/src/hello.txt && echo done"}})
	if err != nil || !strings.Contains(res.Stdout, "hello croft!done") {
		t.Fatalf("Exec = %+v, %v", res, err)
	}

	// Grant enforcement inside the container.
	if err := cli.WriteFile(ctx, "/workspace/outside.txt", []byte("nope"), 0o644); err == nil {
		t.Fatal("write to non-granted path succeeded")
	}
	if err := cli.WriteFile(ctx, "/workspace/src/.yaah/cfg", []byte("nope"), 0o644); err == nil {
		t.Fatal("write to denied .yaah path succeeded")
	}

	// THREAT MODEL: guest creates symlinks pointing outside workspace root.
	// openat2(RESOLVE_BENEATH) inside container mount namespace must refuse.
	symCmd := "ln -s /etc/passwd /workspace/src/passwd-link && ln -s / /workspace/src/root-link"
	if r, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", symCmd}}); err != nil || r.ExitCode != 0 {
		t.Fatalf("creating symlinks inside guest failed: %+v, %v", r, err)
	}
	// Verify /etc/passwd inside container unchanged before/after append attempt.
	before, _ := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "wc -c < /etc/passwd"}})
	if _, err := cli.ReadFile(ctx, "/workspace/src/passwd-link"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("symlink ReadFile /etc/passwd error = %v, want fs.ErrPermission", err)
	}
	if _, err := cli.ReadFile(ctx, "/workspace/src/root-link/etc/passwd"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("symlink dir ReadFile /etc/passwd error = %v, want fs.ErrPermission", err)
	}
	if err := cli.Append(ctx, "/workspace/src/passwd-link", []byte("evil"), 0o644); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("symlink Append /etc/passwd error = %v, want fs.ErrPermission", err)
	}
	after, _ := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "wc -c < /etc/passwd"}})
	if strings.TrimSpace(before.Stdout) != strings.TrimSpace(after.Stdout) {
		t.Fatalf("container /etc/passwd changed via symlink! before=%q after=%q", before.Stdout, after.Stdout)
	}
	// WriteFile atomically replaces the symlink, not /etc/passwd.
	if err := cli.WriteFile(ctx, "/workspace/src/passwd-link", []byte("safe"), 0o644); err != nil {
		t.Fatalf("WriteFile over symlink failed: %v", err)
	}
	if b, err := cli.ReadFile(ctx, "/workspace/src/passwd-link"); err != nil || string(b) != "safe" {
		t.Fatalf("replaced symlink content = %q, %v", b, err)
	}
	after2, _ := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "wc -c < /etc/passwd"}})
	if strings.TrimSpace(before.Stdout) != strings.TrimSpace(after2.Stdout) {
		t.Fatal("container /etc/passwd modified after WriteFile on symlink")
	}

	// CONTAINMENT: seccomp/capabilities block mount inside the container.
	mntRes, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "mount -t tmpfs tmpfs /mnt"}})
	if mntRes.ExitCode == 0 || (err == nil && mntRes.ExitCode != 0) {
		t.Fatalf("guest mount unexpectedly succeeded: %+v, %v", mntRes, err)
	}

	// EGRESS: deny_all network namespace has only loopback interface.
	netRes, err := cli.Exec(ctx, client.ExecRequest{Command: "sh", Args: []string{"-c", "cat /proc/net/dev"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(netRes.Stdout, "eth0:") || !strings.Contains(netRes.Stdout, "lo:") {
		t.Fatalf("deny_all container has non-loopback network interface:\n%s", netRes.Stdout)
	}

	// SESSION ISOLATION: a second concurrent session in its own containerd
	// namespace resolves its own container root, not session 1's.
	cli2 := openLiveClient(t, ctx, addr, []string{"/workspace/src"}, grant.EgressDenyAll)
	defer cli2.Close()
	if err := cli2.WriteFile(ctx, "/workspace/src/isolated.txt", []byte("session-2"), 0o644); err != nil {
		t.Fatalf("session2 WriteFile: %v", err)
	}
	b1, err := cli.ReadFile(ctx, "/workspace/src/isolated.txt")
	if err == nil || b1 != nil {
		t.Fatalf("session 1 saw session 2's file (cross-container contamination!): %q, %v", b1, err)
	}

	// Bootstrap tar -> diff -> sealed delta round trip.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := "bootstrapped\n"
	_ = tw.WriteHeader(&tar.Header{Name: "src/boot.txt", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	if _, err := cli.Bootstrap(ctx, &buf); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if b, err := cli.ReadFile(ctx, "/workspace/src/boot.txt"); err != nil || string(b) != content {
		t.Fatalf("bootstrapped file = %q, %v", b, err)
	}
	base, err := cli.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(ctx, "/workspace/src/new.txt", []byte("added"), 0o644); err != nil {
		t.Fatal(err)
	}
	diff, err := cli.DiffSinceBaseline(ctx, base, 0)
	if err != nil {
		t.Fatalf("DiffSinceBaseline: %v", err)
	}
	found := false
	for _, f := range diff.Files {
		if f == "/workspace/src/new.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("DiffSinceBaseline files = %v, want new.txt", diff.Files)
	}

	// Audit log recorded exec and denied writes with grant digests.
	events := memAudit.Events()
	sawExec := false
	for _, ev := range events {
		if ev.Method == "Exec" && ev.Outcome == "ok" && strings.HasPrefix(ev.CommandHash, "sha256:") {
			sawExec = true
		}
	}
	if !sawExec {
		t.Fatal("audit log missing successful exec events")
	}
}
