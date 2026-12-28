// Package grant defines yate's neutral, immutable per-session authority schema.
//
// A grant is compiled by the host from its own authority model and presented at
// session open. The service hashes it once, binds the capability token to that
// hash, and refuses to widen it for the lifetime of the session. No field names
// or values here depend on containerd or OCI internals.
package grant

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Version is the current grant schema version. A peer that does not recognize
// the version must fail closed rather than interpret unknown fields.
const Version = 1

// EgressPosture is the network authority available to a session.
type EgressPosture string

const (
	EgressDenyAll  EgressPosture = "deny_all"
	EgressBroker   EgressPosture = "broker"
	EgressAllowAll EgressPosture = "allow_all"
)

// Limits bounds both container resources and protocol data transfer. A zero
// value means "declared unbounded"; SubsetOf treats a bounded parent limit as
// stricter than an unbounded child limit.
type Limits struct {
	CPUQuotaNanos  int64 `json:"cpu_quota_nanos"`
	MemoryBytes    int64 `json:"memory_bytes"`
	Pids           int64 `json:"pids"`
	MaxOutputBytes int64 `json:"max_output_bytes"`
	MaxFileBytes   int64 `json:"max_file_bytes"`
	MaxExecSeconds int64 `json:"max_exec_seconds"`
}

// Grant is the complete, immutable authority for one remote workspace session.
// Paths are POSIX and absolute inside the workspace (never host paths). Deny
// patterns are globs relative to Root and take precedence over WritableRoots.
type Grant struct {
	Version       int           `json:"version"`
	Root          string        `json:"root"`
	WritableRoots []string      `json:"writable_roots"`
	DenyPatterns  []string      `json:"deny_patterns"`
	Egress        EgressPosture `json:"egress"`
	EgressHosts   []string      `json:"egress_hosts,omitempty"`
	Limits        Limits        `json:"limits"`
	ImageDigest   string        `json:"image_digest"`
	TTLNanos      int64         `json:"ttl_nanos"`
}

// ValidationError identifies the field that made a grant invalid.
type ValidationError struct {
	Field string
	Why   string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("invalid grant %s: %s", e.Field, e.Why)
}

func invalid(field, why string) error { return &ValidationError{Field: field, Why: why} }

// TTL returns the session lifetime declared by the grant.
func (g Grant) TTL() time.Duration { return time.Duration(g.TTLNanos) }

// Normalize returns a copy with deterministic ordering and cleaned paths. It
// does not validate; call Validate before relying on a normalized grant.
func (g Grant) Normalize() Grant {
	n := g
	n.Root = cleanPath(g.Root)
	n.WritableRoots = normalizeList(g.WritableRoots, cleanPath)
	n.DenyPatterns = normalizeList(g.DenyPatterns, cleanPattern)
	n.EgressHosts = normalizeList(g.EgressHosts, func(s string) string {
		return strings.ToLower(strings.TrimSpace(s))
	})
	return n
}

// Validate checks that every field is well-formed and internally consistent.
func (g Grant) Validate() error {
	if g.Version != Version {
		return invalid("version", fmt.Sprintf("unsupported version %d (want %d)", g.Version, Version))
	}
	if !pathAbs(g.Root) || g.Root != cleanPath(g.Root) {
		return invalid("root", "must be a clean, absolute POSIX path")
	}
	seen := map[string]bool{}
	for _, r := range g.WritableRoots {
		if !pathAbs(r) || r != cleanPath(r) {
			return invalid("writable_roots", fmt.Sprintf("%q is not a clean, absolute POSIX path", r))
		}
		if r == g.Root {
			return invalid("writable_roots", fmt.Sprintf("%q names the whole workspace; leave writable_roots empty for no writes or grant subtrees", r))
		}
		if !under(g.Root, r) {
			return invalid("writable_roots", fmt.Sprintf("%q is outside root %q", r, g.Root))
		}
		if seen[r] {
			return invalid("writable_roots", fmt.Sprintf("duplicate entry %q", r))
		}
		seen[r] = true
	}
	for _, p := range g.DenyPatterns {
		raw := strings.TrimSpace(p)
		if raw == "" || raw != p || strings.ContainsAny(raw, "\x00") || pathAbs(raw) {
			return invalid("deny_patterns", fmt.Sprintf("%q is not a clean relative glob", p))
		}
		for _, seg := range strings.Split(raw, "/") {
			if seg == ".." {
				return invalid("deny_patterns", fmt.Sprintf("%q must be relative to root", p))
			}
		}
		if raw != cleanPattern(raw) {
			return invalid("deny_patterns", fmt.Sprintf("%q is not a clean relative glob", p))
		}
		if _, err := compilePattern(raw); err != nil {
			return invalid("deny_patterns", err.Error())
		}
	}
	switch g.Egress {
	case EgressDenyAll:
		if len(g.EgressHosts) != 0 {
			return invalid("egress_hosts", "hosts cannot be set with deny_all")
		}
	case EgressAllowAll:
		if len(g.EgressHosts) != 0 {
			return invalid("egress_hosts", "hosts cannot be set with allow_all")
		}
	case EgressBroker:
		seenHosts := map[string]bool{}
		for _, h := range g.EgressHosts {
			if !validHost(h) {
				return invalid("egress_hosts", fmt.Sprintf("%q is not an exact host or host:port", h))
			}
			if seenHosts[h] {
				return invalid("egress_hosts", fmt.Sprintf("duplicate host %q", h))
			}
			seenHosts[h] = true
		}
	default:
		return invalid("egress", fmt.Sprintf("unknown posture %q", g.Egress))
	}
	l := g.Limits
	for _, lim := range []struct {
		name string
		v    int64
	}{
		{"limits.cpu_quota_nanos", l.CPUQuotaNanos},
		{"limits.memory_bytes", l.MemoryBytes},
		{"limits.pids", l.Pids},
		{"limits.max_output_bytes", l.MaxOutputBytes},
		{"limits.max_file_bytes", l.MaxFileBytes},
		{"limits.max_exec_seconds", l.MaxExecSeconds},
	} {
		if lim.v < 0 {
			return invalid(lim.name, "must be non-negative")
		}
	}
	if !validDigest(g.ImageDigest) {
		return invalid("image_digest", "must be a pinned sha256:<64 hex> digest")
	}
	if g.TTLNanos <= 0 || g.TTLNanos > int64(24*time.Hour) {
		return invalid("ttl_nanos", "must be positive and at most 24h")
	}
	return nil
}

// Hash returns the deterministic content hash of the normalized grant. Two
// grants with the same authority but different list ordering hash identically.
// An invalid grant produces an error rather than a hash that might be trusted.
func (g Grant) Hash() (string, error) {
	if err := g.Validate(); err != nil {
		return "", err
	}
	n := g.Normalize()
	b, err := json.Marshal(n)
	if err != nil {
		return "", fmt.Errorf("canonicalize grant: %w", err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// SubsetOf reports whether g is conservatively no broader than parent.
//
// The comparison is conservative rather than complete: deny patterns are only
// compared by exact inclusion because a general glob containment decision is
// undecidable in the general case. When in doubt, it returns false.
func (g Grant) SubsetOf(parent Grant) bool {
	g, parent = g.Normalize(), parent.Normalize()
	if g.Version != parent.Version || g.Root != parent.Root {
		return false
	}
	if g.ImageDigest != parent.ImageDigest || g.TTLNanos > parent.TTLNanos {
		return false
	}
	for _, w := range g.WritableRoots {
		allowed := false
		for _, pw := range parent.WritableRoots {
			if w == pw || under(pw, w) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	// Every parent denial must still be denied by the child.
	for _, pd := range parent.DenyPatterns {
		if !slices.Contains(g.DenyPatterns, pd) {
			return false
		}
	}
	if egressRank(g.Egress) > egressRank(parent.Egress) {
		return false
	}
	if g.Egress == EgressBroker {
		for _, h := range g.EgressHosts {
			if !slices.Contains(parent.EgressHosts, h) {
				return false
			}
		}
	}
	return limitsSubset(g.Limits, parent.Limits)
}

// WriteAllowed checks a clean absolute workspace path against writable roots
// and deny patterns. It is a lexical check; the server's guard additionally
// resolves symlinks safely before calling it.
func (g Grant) WriteAllowed(abs string) bool {
	if !pathAbs(abs) || !under(g.Root, abs) {
		return false
	}
	rel := strings.TrimPrefix(abs, g.Root+"/")
	if rel == "" || rel == abs {
		return false
	}
	allowed := false
	for _, w := range g.WritableRoots {
		if abs == w || under(w, abs) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	return !g.Denied(rel)
}

// Denied reports whether a root-relative path matches any deny pattern.
func (g Grant) Denied(rel string) bool {
	rel = cleanPattern(rel)
	for _, p := range g.DenyPatterns {
		if re, err := compilePattern(p); err == nil && re.MatchString(rel) {
			return true
		}
	}
	return false
}

func egressRank(e EgressPosture) int {
	switch e {
	case EgressDenyAll:
		return 0
	case EgressBroker:
		return 1
	case EgressAllowAll:
		return 2
	default:
		return -1
	}
}

func limitsSubset(child, parent Limits) bool {
	check := func(c, p int64) bool {
		return p == 0 || (c > 0 && c <= p)
	}
	return check(child.CPUQuotaNanos, parent.CPUQuotaNanos) &&
		check(child.MemoryBytes, parent.MemoryBytes) &&
		check(child.Pids, parent.Pids) &&
		check(child.MaxOutputBytes, parent.MaxOutputBytes) &&
		check(child.MaxFileBytes, parent.MaxFileBytes) &&
		check(child.MaxExecSeconds, parent.MaxExecSeconds)
}

// cleanPath normalizes a POSIX path without consulting the host OS (so Windows
// clients and Linux servers agree on workspace paths).
func cleanPath(p string) string {
	p = strings.ReplaceAll(p, "\x00", "")
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "" {
		return ""
	}
	abs := strings.HasPrefix(p, "/")
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 && out[len(out)-1] != ".." {
				out = out[:len(out)-1]
			} else if !abs {
				out = append(out, "..")
			}
		default:
			out = append(out, part)
		}
	}
	if abs {
		return "/" + strings.Join(out, "/")
	}
	if len(out) == 0 {
		return "."
	}
	return strings.Join(out, "/")
}

func pathAbs(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsRune(p, 0)
}

func under(parent, child string) bool {
	if parent == "/" {
		return strings.HasPrefix(child, "/") && child != "/"
	}
	return strings.HasPrefix(child, parent+"/")
}

func normalizeList(in []string, norm func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		n := norm(s)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func cleanPattern(p string) string {
	return strings.TrimPrefix(cleanPath(strings.TrimSpace(p)), "./")
}

// compilePattern compiles a conservative root-relative glob in gitignore style:
// '*' matches within one path segment, '?' one character within a segment, and
// '**' matches zero or more path segments. A pattern without '/' matches any
// basename at any depth; a pattern with '/' is anchored to root unless it
// starts with "**/".
func compilePattern(p string) (*regexp.Regexp, error) {
	if strings.ContainsAny(p, "\x00()[]{}^$+|\\") {
		return nil, errors.New("pattern contains unsupported metacharacters")
	}
	var b strings.Builder
	b.WriteString("^")
	if !strings.Contains(p, "/") {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(p); {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i += 2
		case p[i] == '*':
			b.WriteString("[^/]*")
			i++
		case p[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
			i++
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func validHost(h string) bool {
	host, port, hasPort := strings.Cut(h, ":")
	if hasPort && (port == "" || !isPort(port)) {
		return false
	}
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
	}
	return n > 0 && n <= 65535
}

var digestHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validDigest(d string) bool {
	algo, hexPart, ok := strings.Cut(d, ":")
	return ok && algo == "sha256" && digestHex.MatchString(hexPart)
}
