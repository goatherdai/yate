//go:build linux

package server_test

import (
	"os"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/goatherdai/yate/grant"
	"github.com/goatherdai/yate/server"
	"golang.org/x/sys/unix"
)

func newTempGuard(t *testing.T, writableRoots []string) (*server.ContainerGuard, string, grant.Grant) {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "yate-guard-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	// Root is outside host mounts; guard relative paths under it.
	// Use root itself as the workspace root with a matching grant.
	g := grant.Grant{
		Version:       grant.Version,
		Root:          root,
		WritableRoots: writableRoots,
		DenyPatterns:  []string{"**/.yaah/**"},
		Egress:        grant.EgressDenyAll,
		ImageDigest:   testImageDigest,
		TTLNanos:      int64(5 * time.Minute),
	}
	for i := range g.WritableRoots {
		g.WritableRoots[i] = root + g.WritableRoots[i]
	}
	if len(writableRoots) > 0 {
		for _, w := range g.WritableRoots {
			if err := os.MkdirAll(w, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	guard := server.NewContainerGuard(fd, g)
	t.Cleanup(guard.Close)
	return guard, root, g
}

func TestOpenAt2BlocksSymlinkEscapes(t *testing.T) {
	guard, root, _ := newTempGuard(t, []string{"/src"})

	// Secret outside workspace root.
	secretDir, err := os.MkdirTemp("/tmp", "yate-secret-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(secretDir)
	secretPath := path.Join(secretDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(secretPath, path.Join(root, "src/link-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretDir, path.Join(root, "src/link-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../..", path.Join(root, "src/link-up")); err != nil {
		t.Fatal(err)
	}
	// Inside-root symlink is allowed.
	if err := os.WriteFile(path.Join(root, "src/real.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", path.Join(root, "src/ok-link")); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{
		path.Join(root, "src/link-file"),
		path.Join(root, "src/link-dir/secret.txt"),
		path.Join(root, "src/link-up/etc/passwd"),
	} {
		if _, err := guard.ReadFile(p); err == nil {
			t.Errorf("ReadFile(%q) escaped workspace via symlink", p)
		}
		if err := guard.Append(p, []byte("bad"), 0o644); err == nil {
			t.Errorf("Append(%q) followed symlink outside workspace", p)
		}
	}

	// WriteFile atomically REPLACES the symlink itself; it must not write
	// through to the symlink's outside target.
	if err := guard.WriteFile(path.Join(root, "src/link-file"), []byte("replaced"), 0o644); err != nil {
		t.Fatalf("WriteFile on symlink path: %v", err)
	}
	if b, _ := os.ReadFile(secretPath); string(b) != "top-secret" {
		t.Fatalf("outside target modified through symlink write! got %q", b)
	}
	if fi, err := os.Lstat(path.Join(root, "src/link-file")); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected symlink replaced by regular file, got %v", fi)
	}

	// Inside-root symlink read succeeds.
	if b, err := guard.ReadFile(path.Join(root, "src/ok-link")); err != nil || string(b) != "inside" {
		t.Fatalf("inside-root symlink read failed: %q, %v", b, err)
	}

	// Remove on a symlink unlinks only the link, never its target.
	if err := os.Symlink(secretDir, path.Join(root, "src/linked-dir")); err != nil {
		t.Fatal(err)
	}
	if err := guard.RemoveAll(path.Join(root, "src/linked-dir")); err != nil {
		t.Fatalf("RemoveAll on symlink: %v", err)
	}
	if _, err := os.Stat(secretPath); err != nil {
		t.Fatalf("RemoveAll descended into symlink target outside workspace: %v", err)
	}
}

func TestOpenAt2SymlinkRaceNeverEscapes(t *testing.T) {
	guard, root, _ := newTempGuard(t, []string{"/src"})
	inside := path.Join(root, "src/inside.txt")
	if err := os.WriteFile(inside, []byte("SAFE"), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := "/tmp/yate-race-secret-probe"
	if err := os.WriteFile(secret, []byte("PWNED"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(secret)

	link := path.Join(root, "src/racy")
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Racer atomically swaps the symlink target between inside and outside.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := secret
			if i%2 == 0 {
				target = "inside.txt"
			}
			tmp := path.Join(root, "src/.swap-tmp")
			_ = os.Symlink(target, tmp)
			_ = os.Rename(tmp, link)
		}
	}()

	// Concurrent readers must never read the outside secret.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				b, err := guard.ReadFile(link)
				if err == nil && string(b) == "PWNED" {
					t.Error("read outside secret through raced symlink!")
					return
				}
			}
		}()
	}
	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestOpenAt2RefusesNonRegularReads(t *testing.T) {
	guard, root, _ := newTempGuard(t, []string{"/src"})
	fifo := path.Join(root, "src/fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := guard.ReadFile(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadFile on FIFO succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFile on FIFO blocked instead of failing closed")
	}
}
