package server_test

import (
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/grant"
	"github.com/goatherdai/yate/server"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

func ociGrant(egress grant.EgressPosture, hosts ...string) grant.Grant {
	return grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src"},
		DenyPatterns:  []string{"**/.yaah/**"},
		Egress:        egress,
		EgressHosts:   hosts,
		Limits: grant.Limits{
			CPUQuotaNanos: 50_000_000, // half CPU
			MemoryBytes:   256 << 20,
			Pids:          64,
		},
		ImageDigest: "sha256:" + strings.Repeat("ab", 32),
		TTLNanos:    int64(5 * time.Minute),
	}
}

func TestLowerGrantToOCI(t *testing.T) {
	cases := []struct {
		egress   grant.EgressPosture
		hosts    []string
		wantNet  string
		wantHost []string
	}{
		{grant.EgressDenyAll, nil, "none", nil},
		{grant.EgressBroker, []string{"proxy.example.com:443"}, "broker", []string{"proxy.example.com"}},
		{grant.EgressAllowAll, nil, "host", nil},
	}
	for _, tc := range cases {
		g := ociGrant(tc.egress, tc.hosts...)
		low, err := server.LowerGrantToOCI(g, "docker.io/library/yaah-workspace:latest", "/run/containerd/containerd.sock", "yate-ns", "/tmp/fifo", "/tmp/stage")
		if err != nil {
			t.Fatalf("LowerGrantToOCI(%s): %v", tc.egress, err)
		}
		if low.AdapterConfig.Network != tc.wantNet {
			t.Errorf("network = %q, want %q", low.AdapterConfig.Network, tc.wantNet)
		}
		if len(low.AdapterConfig.BrokerHosts) != len(tc.wantHost) {
			t.Errorf("broker hosts = %v, want %v", low.AdapterConfig.BrokerHosts, tc.wantHost)
		}
		if len(g.WritableRoots) == 0 && !low.AdapterConfig.MaskWorkspace {
			t.Error("expected MaskWorkspace for all-read-only grant")
		}
		// Egress is unshared for deny_all/broker and host only for allow_all.
		hasNetNS := false
		for _, ns := range low.OCISpec.Linux.Namespaces {
			if ns.Type == specs.NetworkNamespace {
				hasNetNS = true
			}
		}
		if tc.egress != grant.EgressAllowAll && !hasNetNS {
			t.Errorf("egress %s must use unshared network namespace", tc.egress)
		}
	}
}

func TestLowerGrantToOCIWholeWorkspaceWritable(t *testing.T) {
	g := ociGrant(grant.EgressDenyAll)
	g.WritableRoots = []string{"/workspace"}
	low, err := server.LowerGrantToOCI(g, "img", "addr", "ns", "/tmp/fifo", "/tmp/stage")
	if err != nil {
		t.Fatalf("whole-workspace writable grant failed lowering: %v", err)
	}
	if low.AdapterConfig.MaskWorkspace {
		t.Fatal("whole-workspace writable grant must not set MaskWorkspace")
	}
	if err := server.VerifyOCISpec(low.OCISpec, g); err != nil {
		t.Fatalf("VerifyOCISpec rejected lowered spec: %v", err)
	}
	// And verify the read-only-elsewhere invariant still catches rw root when
	// grant only covers a subdirectory.
	g.WritableRoots = []string{"/workspace/src"}
	lowSub, err := server.LowerGrantToOCI(g, "img", "addr", "ns", "/tmp/fifo", "/tmp/stage")
	if err != nil {
		t.Fatal(err)
	}
	for i := range lowSub.OCISpec.Mounts {
		if lowSub.OCISpec.Mounts[i].Destination == "/workspace" {
			lowSub.OCISpec.Mounts[i].Options = []string{"rbind", "rw"}
		}
	}
	if err := server.VerifyOCISpec(lowSub.OCISpec, g); err == nil {
		t.Fatal("VerifyOCISpec accepted rw root mount when only subdir granted")
	}
}

func TestLowerGrantRejectsHostMountDirsAndInvalidGrant(t *testing.T) {
	g := ociGrant(grant.EgressDenyAll)
	if _, err := server.LowerGrantToOCI(g, "img", "addr", "ns", "/Users/greg/fifo", "/tmp/stage"); err == nil {
		t.Fatal("FIFO under host mount was accepted")
	}
	if _, err := server.LowerGrantToOCI(g, "img", "addr", "ns", "/tmp/fifo", "/Users/greg/stage"); err == nil {
		t.Fatal("staging under host mount was accepted")
	}
	bad := g
	bad.Root = "relative"
	if _, err := server.LowerGrantToOCI(bad, "img", "addr", "ns", "/tmp/fifo", "/tmp/stage"); err == nil {
		t.Fatal("invalid grant was accepted")
	}
}

func TestVerifyOCISpecRejectsAdversarialSpecs(t *testing.T) {
	g := ociGrant(grant.EgressDenyAll)
	low, err := server.LowerGrantToOCI(g, "img", "addr", "ns", "/tmp/fifo", "/tmp/stage")
	if err != nil {
		t.Fatal(err)
	}
	base := low.OCISpec
	if err := server.VerifyOCISpec(base, g); err != nil {
		t.Fatalf("baseline spec failed verification: %v", err)
	}

	mutants := map[string]func(*specs.Spec){
		"writable rootfs": func(s *specs.Spec) { s.Root.Readonly = false },
		"add SYS_ADMIN": func(s *specs.Spec) {
			s.Process.Capabilities.Bounding = append(s.Process.Capabilities.Bounding, "CAP_SYS_ADMIN")
		},
		"disable no_new_privs": func(s *specs.Spec) { s.Process.NoNewPrivileges = false },
		"drop seccomp":         func(s *specs.Spec) { s.Linux.Seccomp = nil },
		"host net namespace":   func(s *specs.Spec) { removeNetNS(s) },
		"user namespace": func(s *specs.Spec) {
			s.Linux.Namespaces = append(s.Linux.Namespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
		},
		"mount host etc": func(s *specs.Spec) {
			s.Mounts = append(s.Mounts, specs.Mount{Type: "bind", Source: "/etc", Destination: "/workspace/src/etc", Options: []string{"ro"}})
		},
		"mount host home rw": func(s *specs.Spec) {
			s.Mounts = append(s.Mounts, specs.Mount{Type: "bind", Source: "/Users/greg", Destination: "/workspace/src/home", Options: []string{"rw"}})
		},
		"writable root bind": func(s *specs.Spec) { s.Mounts[2].Options = []string{"rbind", "rw"} },
		"writable outside grant": func(s *specs.Spec) {
			s.Mounts = append(s.Mounts, specs.Mount{Type: "bind", Source: "/tmp/x", Destination: "/workspace/docs", Options: []string{"rw"}})
		},
		"raise memory limit": func(s *specs.Spec) {
			m := int64(8 << 30)
			s.Linux.Resources.Memory.Limit = &m
		},
	}
	for name, mutate := range mutants {
		t.Run(name, func(t *testing.T) {
			clone := deepCopySpec(base)
			mutate(clone)
			if err := server.VerifyOCISpec(clone, g); err == nil {
				t.Fatalf("VerifyOCISpec accepted mutant %q", name)
			}
		})
	}
}

func removeNetNS(s *specs.Spec) {
	var out []specs.LinuxNamespace
	for _, n := range s.Linux.Namespaces {
		if n.Type != specs.NetworkNamespace {
			out = append(out, n)
		}
	}
	s.Linux.Namespaces = out
}

// deepCopySpec re-marshals via manual field copies for the mutable nested fields we mutate.
func deepCopySpec(in *specs.Spec) *specs.Spec {
	out := *in
	root := *in.Root
	proc := *in.Process
	caps := *in.Process.Capabilities
	caps.Bounding = append([]string(nil), caps.Bounding...)
	proc.Capabilities = &caps
	out.Root = &root
	out.Process = &proc
	linux := *in.Linux
	res := *in.Linux.Resources
	mem := *in.Linux.Resources.Memory
	res.Memory = &mem
	linux.Resources = &res
	seccomp := *in.Linux.Seccomp
	linux.Seccomp = &seccomp
	linux.Namespaces = append([]specs.LinuxNamespace(nil), in.Linux.Namespaces...)
	out.Linux = &linux
	mounts := make([]specs.Mount, len(in.Mounts))
	for i, m := range in.Mounts {
		mounts[i] = m
		mounts[i].Options = append([]string(nil), m.Options...)
	}
	out.Mounts = mounts
	return &out
}
