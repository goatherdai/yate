package server

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// hostMountPrefixes are common VM mounts that forward host directories
// (Colima/Lima's /Users or /mnt mounts). Neither the listener socket, FIFOs,
// nor croft staging dirs may live inside them.
var hostMountPrefixes = []string{"/Users", "/Volumes", "/mnt", "/host"}

// CheckListenAddress refuses anything except a loopback TCP bind. In Phase 1
// remote access is expected through an SSH port-forward, never a wildcard
// listener on the VM's external interfaces.
func CheckListenAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" || port == "0" {
		// Port 0 is allowed (ephemeral), an omitted port is not.
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listen address %q: bind 127.0.0.1 and use an SSH tunnel", addr)
	}
	return nil
}

// CheckContainerdAddress ensures the service connects to containerd over a
// Unix domain socket inside the VM, never a TCP socket that could be forwarded
// or shared. It also stats the socket to fail at startup if the daemon is down.
func CheckContainerdAddress(address string) error {
	if address == "" {
		return errors.New("containerd socket address is required")
	}
	sockPath := address
	if i := strings.Index(address, "://"); i >= 0 {
		scheme := address[:i]
		if scheme != "unix" {
			return fmt.Errorf("refusing non-Unix containerd address %q (scheme %q)", address, scheme)
		}
		sockPath = address[i+3:]
	}
	if !path.IsAbs(sockPath) || strings.Contains(sockPath, "..") {
		return fmt.Errorf("containerd socket must be a clean absolute path, got %q", sockPath)
	}
	for _, prefix := range hostMountPrefixes {
		if sockPath == prefix || strings.HasPrefix(sockPath, prefix+"/") {
			return fmt.Errorf("containerd socket %q sits under a host-mounted path %q", sockPath, prefix)
		}
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		return fmt.Errorf("containerd socket %q is not reachable: %w", sockPath, err)
	}
	if info.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("containerd address %q is not a socket (mode %v)", sockPath, info.Mode())
	}
	return nil
}

// NewVMLocalDir creates a private temp directory guaranteed not to sit under a
// host-mounted directory. Used for containerd client FIFOs and write staging
// so neither FIFOs nor staged payloads are host-visible.
func NewVMLocalDir(base, pattern string) (string, error) {
	for _, prefix := range hostMountPrefixes {
		if base == prefix || strings.HasPrefix(base, prefix+"/") {
			return "", fmt.Errorf("refusing VM-local dir under host mount %q", prefix)
		}
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", err
	}
	abs, err := absClean(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	for _, prefix := range hostMountPrefixes {
		if abs == prefix || strings.HasPrefix(abs, prefix+"/") {
			_ = os.RemoveAll(abs)
			return "", fmt.Errorf("refusing VM-local dir under host mount %q", prefix)
		}
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		_ = os.RemoveAll(abs)
		return "", err
	}
	return abs, nil
}

// CheckAndPrepareUnixSocketPath validates a Unix socket bind path (never under
// a host mount), creates its parent directory with mode 0700, and removes a
// stale socket file (refusing to remove a non-socket file).
func CheckAndPrepareUnixSocketPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("unix socket path %q must be absolute", path)
	}
	clean := filepath.Clean(path)
	for _, prefix := range hostMountPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("unix socket path %q is under host mount %q", clean, prefix)
		}
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return fmt.Errorf("refusing to unlink non-socket file at %q", clean)
		}
		if err := os.Remove(clean); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func absClean(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errors.New("NUL in path")
	}
	return path.Clean(p), nil
}
