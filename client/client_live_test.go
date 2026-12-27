//go:build livehost

package client_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/client"
	"github.com/goatherdai/yate/grant"
)

// TestLiveHostWorkspace exercises the host client against a yate serve
// process running inside the VM (reached e.g. via colima ssh -L). Run with:
//
//	YATE_ENDPOINT=127.0.0.1:19248 YATE_IMAGE_DIGEST=sha256:... \
//	  go test -tags livehost ./client -run TestLiveHostWorkspace -v
func TestLiveHostWorkspace(t *testing.T) {
	endpoint := os.Getenv("YATE_ENDPOINT")
	if endpoint == "" {
		t.Skip("YATE_ENDPOINT not set")
	}
	digest := os.Getenv("YATE_IMAGE_DIGEST")
	if digest == "" {
		t.Fatal("YATE_IMAGE_DIGEST must be set")
	}
	cli, err := client.Dial(t.Context(), endpoint, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	g := grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src"},
		DenyPatterns:  []string{"**/.yaah/**"},
		Egress:        grant.EgressDenyAll,
		Limits: grant.Limits{
			MemoryBytes:    512 << 20,
			Pids:           128,
			MaxOutputBytes: 1 << 20,
			MaxFileBytes:   8 << 20,
			MaxExecSeconds: 60,
		},
		ImageDigest: digest,
		TTLNanos:    int64(10 * time.Minute),
	}
	if err := cli.Open(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Destroy(t.Context()) })
	if err := cli.Create(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := cli.MkdirAll(t.Context(), "/workspace/src", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(t.Context(), "/workspace/src/a.txt", []byte("from macOS host"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cli.Append(t.Context(), "/workspace/src/a.txt", []byte(" via yate"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := cli.ReadFile(t.Context(), "/workspace/src/a.txt")
	if err != nil || string(got) != "from macOS host via yate" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	rng, err := cli.ReadRange(t.Context(), "/workspace/src/a.txt", 5, 4)
	if err != nil || string(rng) != "macO" {
		t.Fatalf("ReadRange = %q, %v", rng, err)
	}
	res, err := cli.Exec(t.Context(), client.ExecRequest{Command: "sh", Args: []string{"-c", "cat /workspace/src/a.txt"}})
	if err != nil || strings.TrimSpace(res.Stdout) != "from macOS host via yate" {
		t.Fatalf("Exec = %+v, %v", res, err)
	}
	// Deny pattern enforced inside the container.
	if err := cli.WriteFile(t.Context(), "/workspace/src/.yaah/config.yaml", []byte("evil"), 0o644); err == nil {
		t.Fatal("harness config write was not refused")
	}
}
