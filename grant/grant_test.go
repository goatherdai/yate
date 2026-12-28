package grant

import (
	"strings"
	"testing"
	"time"
)

var testDigest = "sha256:" + strings.Repeat("ab", 32)

func validGrant() Grant {
	return Grant{
		Version:       Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src", "/workspace/tmp"},
		DenyPatterns:  []string{"**/.yaah/**", "*.secret"},
		Egress:        EgressBroker,
		EgressHosts:   []string{"api.example.com:443", "cdn.example.com:443"},
		Limits: Limits{
			CPUQuotaNanos:  10_000_000_000,
			MemoryBytes:    1 << 30,
			Pids:           128,
			MaxOutputBytes: 1 << 20,
			MaxFileBytes:   1 << 20,
			MaxExecSeconds: 600,
		},
		ImageDigest: testDigest,
		TTLNanos:    int64(10 * time.Minute),
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Grant)
		wantErr string
	}{
		{"valid", func(*Grant) {}, ""},
		{"wrong version", func(g *Grant) { g.Version = 2 }, "version"},
		{"relative root", func(g *Grant) { g.Root = "workspace" }, "root"},
		{"unclean root", func(g *Grant) { g.Root = "/workspace/../etc" }, "root"},
		{"root inside writable", func(g *Grant) { g.WritableRoots = append(g.WritableRoots, "/workspace") }, "writable_roots"},
		{"writable outside root", func(g *Grant) { g.WritableRoots = []string{"/etc"} }, "writable_roots"},
		{"relative writable", func(g *Grant) { g.WritableRoots = []string{"src"} }, "writable_roots"},
		{"duplicate writable", func(g *Grant) { g.WritableRoots = []string{"/workspace/src", "/workspace/src"} }, "writable_roots"},
		{"absolute deny", func(g *Grant) { g.DenyPatterns = []string{"/etc/passwd"} }, "deny_patterns"},
		{"traversal deny", func(g *Grant) { g.DenyPatterns = []string{"../.yaah"} }, "deny_patterns"},
		{"bad deny metachar", func(g *Grant) { g.DenyPatterns = []string{"(foo)"} }, "deny_patterns"},
		{"hosts with deny_all", func(g *Grant) { g.Egress = EgressDenyAll }, "egress_hosts"},
		{"hosts with allow_all", func(g *Grant) { g.Egress = EgressAllowAll }, "egress_hosts"},
		{"bad posture", func(g *Grant) { g.Egress = "allow_local" }, "egress"},
		{"bad host", func(g *Grant) { g.EgressHosts = []string{"*.example.com"} }, "egress_hosts"},
		{"bad port", func(g *Grant) { g.EgressHosts = []string{"example.com:99999"} }, "egress_hosts"},
		{"negative limit", func(g *Grant) { g.Limits.Pids = -1 }, "limits.pids"},
		{"untagged digest", func(g *Grant) { g.ImageDigest = "latest" }, "image_digest"},
		{"short digest", func(g *Grant) { g.ImageDigest = "sha256:abcd" }, "image_digest"},
		{"zero ttl", func(g *Grant) { g.TTLNanos = 0 }, "ttl_nanos"},
		{"excessive ttl", func(g *Grant) { g.TTLNanos = int64(25 * time.Hour) }, "ttl_nanos"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := validGrant()
			tc.mutate(&g)
			err := g.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestHashGoldenAndNormalization(t *testing.T) {
	const want = "sha256:be2d000bef7dec9097aef5ad6aa64c06af868d171608ff2a2f8e70b43b4f0fdd"
	g := validGrant()
	h, err := g.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if h != want {
		t.Fatalf("Hash() = %q, want golden %q", h, want)
	}
	// Reordering lists and changing redundant path spellings must not change the hash.
	shuffled := validGrant()
	shuffled.WritableRoots = []string{"/workspace/tmp/./", "/workspace/src"}
	shuffled.DenyPatterns = []string{"*.secret", "**/.yaah/**"}
	shuffled.EgressHosts = []string{"CDN.EXAMPLE.COM:443", "API.EXAMPLE.COM:443"}
	h2, err := shuffled.Normalize().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if h2 != h {
		t.Fatalf("normalization changed hash: %q vs %q", h2, h)
	}
	if got := validGrant().Normalize().Root; got != "/workspace" {
		t.Fatalf("Normalize().Root = %q", got)
	}
	invalid := validGrant()
	invalid.ImageDigest = "latest"
	if _, err := invalid.Hash(); err == nil {
		t.Fatal("Hash() accepted an invalid grant")
	}
}

func TestHashSensitivity(t *testing.T) {
	base := validGrant()
	h, err := base.Hash()
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*Grant){
		"writable":    func(g *Grant) { g.WritableRoots = append(g.WritableRoots, "/workspace/docs") },
		"deny":        func(g *Grant) { g.DenyPatterns = append(g.DenyPatterns, ".agents/**") },
		"egress":      func(g *Grant) { g.Egress = EgressAllowAll; g.EgressHosts = nil },
		"image":       func(g *Grant) { g.ImageDigest = "sha256:" + strings.Repeat("cd", 32) },
		"ttl":         func(g *Grant) { g.TTLNanos++ },
		"memory":      func(g *Grant) { g.Limits.MemoryBytes++ },
		"max_output":  func(g *Grant) { g.Limits.MaxOutputBytes++ },
		"description": func(g *Grant) { g.TTLNanos = int64(10*time.Minute) + 1 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			g := validGrant()
			mutate(&g)
			gh, err := g.Hash()
			if err != nil {
				t.Fatal(err)
			}
			if gh == h {
				t.Fatalf("hash did not change for mutation %q", name)
			}
		})
	}
}

func TestSubsetOf(t *testing.T) {
	parent := validGrant()
	cases := []struct {
		name string
		want bool
		edit func(*Grant)
	}{
		{"identical", true, func(*Grant) {}},
		{"narrower writable", true, func(g *Grant) { g.WritableRoots = []string{"/workspace/src/pkg"} }},
		{"no writes", true, func(g *Grant) { g.WritableRoots = nil }},
		{"more denials", true, func(g *Grant) { g.DenyPatterns = append(g.DenyPatterns, ".agents/**") }},
		{"stricter egress", true, func(g *Grant) { g.Egress = EgressDenyAll; g.EgressHosts = nil }},
		{"narrower hosts", true, func(g *Grant) { g.EgressHosts = []string{"api.example.com:443"} }},
		{"portless host is not a subset", false, func(g *Grant) { g.EgressHosts = []string{"api.example.com"} }},
		{"tighter limits", true, func(g *Grant) { g.Limits.Pids = 16 }},
		{"shorter ttl", true, func(g *Grant) { g.TTLNanos = int64(time.Minute) }},
		{"wider writable", false, func(g *Grant) { g.WritableRoots = append(g.WritableRoots, "/workspace/docs") }},
		{"dropped denial", false, func(g *Grant) { g.DenyPatterns = []string{"*.secret"} }},
		{"wider egress", false, func(g *Grant) { g.Egress = EgressAllowAll; g.EgressHosts = nil }},
		{"extra broker host", false, func(g *Grant) { g.EgressHosts = append(g.EgressHosts, "evil.example.com") }},
		{"looser limits", false, func(g *Grant) { g.Limits.Pids = 0 }},
		{"higher limit", false, func(g *Grant) { g.Limits.Pids = 999 }},
		{"longer ttl", false, func(g *Grant) { g.TTLNanos = int64(time.Hour) }},
		{"different image", false, func(g *Grant) { g.ImageDigest = "sha256:" + strings.Repeat("ef", 32) }},
		{"different root", false, func(g *Grant) { g.Root = "/other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			child := parent
			tc.edit(&child)
			if got := child.SubsetOf(parent); got != tc.want {
				t.Fatalf("SubsetOf() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWriteAllowedAndDenyPatterns(t *testing.T) {
	g := validGrant()
	cases := []struct {
		path string
		want bool
	}{
		{"/workspace/src/main.go", true},
		{"/workspace/src/.yaah/config.yaml", false},
		{"/workspace/.yaah/config.yaml", false},
		{"/workspace/src/top.secret", false},
		{"/workspace/src/nested/top.secret", false},
		{"/workspace/docs/readme.md", false},
		{"/workspace", false},
		{"/etc/passwd", false},
		{"/workspace2/src/main.go", false},
		{"src/main.go", false},
	}
	for _, tc := range cases {
		if got := g.WriteAllowed(tc.path); got != tc.want {
			t.Errorf("WriteAllowed(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDenyDoubleStar(t *testing.T) {
	g := Grant{DenyPatterns: []string{".agents/**/token", "**/secrets/*"}}
	if !g.Denied(".agents/a/b/token") {
		t.Error("expected nested deny")
	}
	if !g.Denied("a/secrets/key") {
		t.Error("expected leading ** deny")
	}
	if g.Denied(".agents/a/token.txt") {
		t.Error("unexpected deny for non-match")
	}
}

func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{
		"/workspace", "/workspace/../etc", "a/b/../../c", "", "..", "/../../",
		"/a//b/./c", "a\\b\\c", "\x00", "/workspace/src/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := cleanPath(s)
		if strings.ContainsAny(got, "\x00") {
			t.Fatalf("cleanPath(%q) retained NUL", s)
		}
		if strings.HasPrefix(got, "/") && got != cleanPath(got) {
			t.Fatalf("cleanPath(%q) is not idempotent: %q", s, got)
		}
		if strings.Contains(got, "/../") || strings.HasSuffix(got, "/..") || strings.Contains(got, "//") {
			t.Fatalf("cleanPath(%q) left traversal or empty segment: %q", s, got)
		}
	})
}

func FuzzWriteAllowedNoPanic(f *testing.F) {
	f.Add("/workspace", "/workspace/src", "/workspace/src/../.yaah")
	f.Add("/", "/tmp", "/workspace/../../etc/passwd")
	f.Fuzz(func(t *testing.T, root, writable, p string) {
		g := Grant{
			Version:       Version,
			Root:          cleanPath(root),
			WritableRoots: []string{cleanPath(writable)},
			DenyPatterns:  []string{".yaah/**"},
		}
		_ = g.WriteAllowed(cleanPath(p))
	})
}
