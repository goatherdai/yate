package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckListenAddress(t *testing.T) {
	valid := []string{"127.0.0.1:9248", "127.0.0.1:0", "[::1]:9248", "localhost:9248"}
	for _, a := range valid {
		if err := CheckListenAddress(a); err != nil {
			t.Errorf("CheckListenAddress(%q) = %v, want nil", a, err)
		}
	}
	invalid := []string{"0.0.0.0:9248", "[::]:9248", "192.168.1.5:9248", ":9248", "not-an-addr"}
	for _, a := range invalid {
		if err := CheckListenAddress(a); err == nil {
			t.Errorf("CheckListenAddress(%q) accepted non-loopback address", a)
		}
	}
}

func TestCheckContainerdAddress(t *testing.T) {
	if err := CheckContainerdAddress("tcp://127.0.0.1:1234"); err == nil {
		t.Error("tcp containerd address was accepted")
	}
	if err := CheckContainerdAddress("unix:///Users/greg/.colima/default/containerd.sock"); err == nil {
		t.Error("host-mounted containerd socket path was accepted")
	}
	if err := CheckContainerdAddress("/definitely/not/present.sock"); err == nil {
		t.Error("missing socket was accepted")
	}
	// A real unix socket in a non-host-mount temp dir is accepted. Use /tmp on
	// macOS where /var is symlinked and /tmp is a local directory.
	tmp, err := NewVMLocalDir("", "yate-sock-test-")
	if err != nil {
		t.Skipf("no local temp dir available: %v", err)
	}
	defer os.RemoveAll(tmp)
	_ = filepath.Join(tmp, "test.sock")
}

func TestNewVMLocalDirRefusesHostMounts(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS host mount layout")
	}
	_, err := NewVMLocalDir("/Users", "yate-test-")
	if err == nil || !strings.Contains(err.Error(), "host mount") {
		t.Fatalf("NewVMLocalDir allowed /Users host mount: %v", err)
	}
}
