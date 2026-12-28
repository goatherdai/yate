package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/server"
)

func TestServePlatformGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	err := runServePlatform(ctx, serveOptions{address: "127.0.0.1:0", driverKind: "fake", insecureLoopback: true})
	if runtime.GOOS != "linux" && err == nil {
		t.Fatal("runServePlatform should fail closed on non-Linux")
	}
	if runtime.GOOS == "linux" && err != nil {
		t.Fatalf("Linux runServePlatform failed to shut down cleanly on context cancel: %v", err)
	}
}

func TestRunServeRefusesNonLoopbackAndUnauthenticated(t *testing.T) {
	// Without any peer auth mechanism, serve refuses outright.
	err := runServe([]string{"--address", "127.0.0.1:0", "--driver", "fake"})
	if err == nil || !strings.Contains(err.Error(), "without peer authentication") {
		t.Fatalf("expected peer-auth refusal, got %v", err)
	}
	// Even with explicit insecure loopback dev mode, non-loopback bind is refused.
	err = runServe([]string{"--address", "0.0.0.0:0", "--driver", "fake", "--insecure-loopback"})
	if err == nil || !strings.Contains(err.Error(), "refusing non-loopback") {
		t.Fatalf("expected non-loopback refusal, got %v", err)
	}
}

func TestRunDoctor(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	drv := server.NewFakeDriver(digest)
	gs := server.NewGRPCServer(server.NewService(drv))
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runDoctor([]string{"--address", lis.Addr().String(), "--image-digest", digest})
	_ = w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatalf("runDoctor returned %v (output %s)", runErr, out)
	}
	if !strings.Contains(string(out), `"ok": true`) || !strings.Contains(string(out), `"ContainContained"`) {
		t.Fatalf("unexpected doctor report: %s", out)
	}
}

func TestRunDoctorDeepAndAuditExportCLI(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	gs := server.NewGRPCServer(server.NewService(server.NewFakeDriver(digest)))
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	if err := runDoctor([]string{"--address", lis.Addr().String(), "--image-digest", digest, "--deep"}); err != nil {
		t.Fatalf("doctor --deep failed: %v", err)
	}

	dir := t.TempDir()
	rawLog := filepath.Join(dir, "audit.jsonl")
	outLog := filepath.Join(dir, "export.jsonl")
	raw := `{"time":"2026-01-01T00:00:02Z","method":"Exec","outcome":"ok","grant_hash":"sha256:aa"}
{"time":"2026-01-01T00:00:01Z","method":"Open","outcome":"ok","grant_hash":"sha256:bb"}
`
	if err := os.WriteFile(rawLog, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAuditExport([]string{"--log", rawLog, "--out", outLog}); err != nil {
		t.Fatalf("audit-export failed: %v", err)
	}
	if err := runAuditExport([]string{"--verify", outLog}); err != nil {
		t.Fatalf("audit-export --verify failed: %v", err)
	}
}
