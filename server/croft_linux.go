//go:build linux

package server

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	croftlib "github.com/goatherdai/croft"
	trace "github.com/goatherdai/goatherd-kernel"
	sbx "github.com/goatherdai/goatherd-runtime/sandbox"
	croftadapter "github.com/goatherdai/goatherd-runtime/sandbox/croft"
	"github.com/goatherdai/yate/grant"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CroftConfig configures the Linux-side driver that owns containerd via croft.
type CroftConfig struct {
	Address     string // VM-local containerd socket (unix:///run/containerd/containerd.sock)
	Namespace   string // containerd namespace, e.g. "yate"
	Image       string // base image reference, e.g. docker.io/library/yaah-workspace:latest
	ImageDigest string // expected pinned manifest digest; grant must match when set
	Snapshotter string // empty uses croft's overlayfs default
	FIFODir     string // base dir for per-session VM-local FIFO dirs ("" -> /tmp)
	StagingDir  string // base dir for per-session VM-local write staging ("" -> /tmp)
}

// CroftDriver provisions real containerd workspaces through goatherd-runtime's
// registered containerd adapter. Clients never reach containerd directly.
type CroftDriver struct {
	cfg CroftConfig
}

// NewCroftDriver validates startup invariants (including that containerd is
// reached over a VM-local Unix socket, never a TCP endpoint).
func NewCroftDriver(cfg CroftConfig) (*CroftDriver, error) {
	if cfg.Image == "" {
		return nil, errors.New("croft driver: image reference is required")
	}
	if cfg.Address == "" {
		cfg.Address = "/run/containerd/containerd.sock"
	}
	if err := CheckContainerdAddress(cfg.Address); err != nil {
		return nil, err
	}
	if cfg.Namespace == "" {
		cfg.Namespace = "yate"
	}
	if cfg.Snapshotter == "" {
		cfg.Snapshotter = "overlayfs"
	}
	return &CroftDriver{cfg: cfg}, nil
}

var _ Driver = (*CroftDriver)(nil)

func (d *CroftDriver) Probe(ctx context.Context, imageDigest string) (ProbeInfo, error) {
	if err := CheckContainerdAddress(d.cfg.Address); err != nil {
		return ProbeInfo{}, err
	}
	if d.cfg.ImageDigest != "" && imageDigest != "" && d.cfg.ImageDigest != imageDigest {
		return ProbeInfo{}, status.Error(codes.FailedPrecondition, "requested image digest differs from service pin")
	}
	digest := imageDigest
	if digest == "" {
		digest = d.cfg.ImageDigest
	}
	return ProbeInfo{
		ServiceVersion:      "0.1.0",
		ProtocolVersion:     "yate.v1",
		ImageDigest:         digest,
		DaemonVersion:       "containerd",
		EnforcementEvidence: "ContainContained",
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
	}, nil
}

func (d *CroftDriver) Capabilities(ctx context.Context) (CapabilitiesInfo, error) {
	return CapabilitiesInfo{
		EnforcementEvidence: "ContainContained",
		WorldState:          WorldActive,
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
		ServiceVersion:  "0.1.0",
		ProtocolVersion: "yate.v1",
	}, nil
}

func (d *CroftDriver) Open(ctx context.Context, sessionID string, g grant.Grant) (Session, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if d.cfg.ImageDigest != "" && d.cfg.ImageDigest != g.ImageDigest {
		return nil, status.Error(codes.PermissionDenied, "grant image digest does not match service image pin")
	}
	fifoBase := d.cfg.FIFODir
	if fifoBase == "" {
		fifoBase = "/tmp"
	}
	stagingBase := d.cfg.StagingDir
	if stagingBase == "" {
		stagingBase = "/tmp"
	}
	fifoDir, err := NewVMLocalDir(fifoBase, "yate-fifo-")
	if err != nil {
		return nil, fmt.Errorf("create VM-local FIFO dir: %w", err)
	}
	stagingDir, err := NewVMLocalDir(stagingBase, "yate-stage-")
	if err != nil {
		_ = os.RemoveAll(fifoDir)
		return nil, fmt.Errorf("create VM-local staging dir: %w", err)
	}

	network := "none"
	brokerHosts := []string(nil)
	switch g.Egress {
	case grant.EgressAllowAll:
		network = "host"
	case grant.EgressBroker:
		network = "broker"
		for _, h := range g.EgressHosts {
			if host, _, ok := strings.Cut(h, ":"); ok {
				h = host
			}
			brokerHosts = append(brokerHosts, h)
		}
	}

	limits := croftadapter.Limits{
		CPUQuota:    g.Limits.CPUQuotaNanos / 1000, // nanos per period -> microseconds
		MemoryBytes: g.Limits.MemoryBytes,
		Pids:        g.Limits.Pids,
	}
	adapterCfg := croftadapter.Config{
		Address:        d.cfg.Address,
		Namespace:      d.cfg.Namespace,
		Image:          d.cfg.Image,
		Snapshotter:    d.cfg.Snapshotter,
		Workdir:        g.Root,
		FIFODir:        fifoDir,
		StagingDir:     stagingDir,
		WritableRoots:  append([]string(nil), g.WritableRoots...),
		MaskWorkspace:  len(g.WritableRoots) == 0,
		Limits:         &limits,
		Network:        network,
		BrokerHosts:    brokerHosts,
		MaxOutputBytes: int(g.Limits.MaxOutputBytes),
	}
	sb, err := sbx.OpenSandbox(croftadapter.BackendName, adapterCfg)
	if err != nil {
		_ = os.RemoveAll(fifoDir)
		_ = os.RemoveAll(stagingDir)
		return nil, fmt.Errorf("open croft sandbox: %w", err)
	}
	keySum := sha256.Sum256([]byte(sessionID + time.Now().String()))
	key := make([]byte, len(keySum))
	copy(key, keySum[:])

	return &croftSession{
		id:         sessionID,
		grant:      g,
		root:       g.Root,
		sb:         sb,
		states:     map[string]capturedState{},
		fifoDir:    fifoDir,
		stagingDir: stagingDir,
		hmacKey:    key,
		expiresAt:  time.Now().Add(g.TTL()),
		state:      WorldActive,
	}, nil
}

type capturedState struct {
	ws    trace.WorkspaceState
	token StateToken
}

type croftSession struct {
	mu         sync.Mutex
	id         string
	grant      grant.Grant
	root       string
	sb         sbx.Sandbox
	states     map[string]capturedState
	baseline   string
	fifoDir    string
	stagingDir string
	hmacKey    []byte
	expiresAt  time.Time
	state      WorldState
	created    bool
	destroyed  bool
}

var _ Session = (*croftSession)(nil)

func (s *croftSession) ID() string         { return s.id }
func (s *croftSession) Grant() grant.Grant { return s.grant }
func (s *croftSession) Workdir() string    { return s.root }

func (s *croftSession) Create(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destroyed {
		return status.Error(codes.FailedPrecondition, "session destroyed")
	}
	if s.created {
		return nil
	}
	if err := s.sb.Create(ctx, sbx.SandboxSpec{Timeout: 5 * time.Minute}); err != nil {
		return err
	}
	s.created = true
	// Capture the post-provision baseline so settlement and diff have a base.
	cs, err := s.sb.Capture(ctx)
	if err != nil {
		return err
	}
	s.baseline, err = s.rememberStateLocked(cs)
	return err
}

func (s *croftSession) Destroy(ctx context.Context) error {
	s.mu.Lock()
	if s.destroyed {
		s.mu.Unlock()
		return nil
	}
	s.destroyed = true
	states := s.states
	s.states = map[string]capturedState{}
	s.mu.Unlock()

	// Release pinned snapshot leases before destroying the container.
	if releaser, ok := s.sb.(interface {
		ReleaseState(context.Context, trace.WorkspaceState) error
	}); ok {
		for _, st := range states {
			_ = releaser.ReleaseState(ctx, st.ws)
		}
	}
	err := s.sb.Destroy(ctx)
	_ = os.RemoveAll(s.fifoDir)
	_ = os.RemoveAll(s.stagingDir)
	s.state = WorldReclaimed
	return err
}

func (s *croftSession) checkRootContainment(p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\\") || !strings.HasPrefix(p, "/") {
		return "", status.Error(codes.InvalidArgument, "path must be an absolute POSIX path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", status.Error(codes.PermissionDenied, "path contains . or .. segments")
		}
	}
	clean := path.Clean(p)
	if clean != s.root && !strings.HasPrefix(clean, strings.TrimSuffix(s.root, "/")+"/") {
		return "", status.Error(codes.PermissionDenied, "path outside grant root")
	}
	return clean, nil
}

func (s *croftSession) checkRead(p string) (string, error) {
	return s.checkRootContainment(p)
}

func (s *croftSession) checkWrite(p string) (string, error) {
	clean, err := s.checkRootContainment(p)
	if err != nil {
		return "", err
	}
	if !s.grant.WriteAllowed(clean) {
		return "", status.Error(codes.PermissionDenied, "path outside grant writable roots or denied")
	}
	return clean, nil
}

func (s *croftSession) ReadFile(ctx context.Context, p string) ([]byte, error) {
	clean, err := s.checkRead(p)
	if err != nil {
		return nil, err
	}
	data, err := s.sb.ReadFile(ctx, clean)
	if err != nil {
		return nil, mapCroftErr(err)
	}
	return data, nil
}

func (s *croftSession) WriteFile(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	clean, err := s.checkWrite(p)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o644
	}
	if err := s.sb.WriteFile(ctx, clean, data, perm.Perm()); err != nil {
		return mapCroftErr(err)
	}
	return nil
}

func (s *croftSession) runShell(ctx context.Context, script string, stdin []byte, args ...string) (sbx.ExecResult, error) {
	argv := append([]string{"-c", script, "yate"}, args...)
	return s.sb.Exec(ctx, sbx.ExecRequest{
		Command: "sh",
		Args:    argv,
		Cwd:     s.root,
		Stdin:   stdin,
		Timeout: 2 * time.Minute,
	})
}

func (s *croftSession) Append(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	clean, err := s.checkWrite(p)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o644
	}
	script := `if [ ! -e "$1" ]; then : > "$1" && chmod "$2" "$1"; fi; cat >> "$1"`
	res, err := s.runShell(ctx, script, data, clean, fmt.Sprintf("%04o", perm.Perm()))
	return mapShellErr(res, err)
}

func (s *croftSession) ReadRange(ctx context.Context, p string, offset, length int64) ([]byte, error) {
	clean, err := s.checkRead(p)
	if err != nil {
		return nil, err
	}
	if offset < 0 || length < 0 {
		return nil, status.Error(codes.InvalidArgument, "negative offset or length")
	}
	if length == 0 {
		return nil, nil
	}
	script := `tail -c +"$1" "$2" | head -c "$3"`
	res, err := s.runShell(ctx, script, nil, strconv.FormatInt(offset+1, 10), clean, strconv.FormatInt(length, 10))
	if err != nil || res.ExitCode != 0 {
		return nil, mapShellErr(res, err)
	}
	return []byte(res.Stdout), nil
}

func (s *croftSession) Stat(ctx context.Context, p string, follow bool) (FileInfo, error) {
	clean, err := s.checkRead(p)
	if err != nil {
		return FileInfo{}, err
	}
	flag := "-L"
	if !follow {
		flag = ""
	}
	script := `stat ` + flag + ` -c '%s %f %Y' "$1" 2>/dev/null`
	res, err := s.runShell(ctx, script, nil, clean)
	if err != nil || res.ExitCode != 0 {
		return FileInfo{}, status.Errorf(codes.NotFound, "stat %s: not found", clean)
	}
	fields := strings.Fields(res.Stdout)
	if len(fields) < 3 {
		return FileInfo{}, status.Error(codes.Internal, "malformed stat output")
	}
	size, err1 := strconv.ParseInt(fields[0], 10, 64)
	modeHex, err2 := strconv.ParseUint(fields[1], 16, 32)
	mtime, err3 := strconv.ParseInt(fields[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return FileInfo{}, status.Error(codes.Internal, "unparseable stat fields")
	}
	mode := linuxModeToFileMode(uint32(modeHex))
	return FileInfo{
		Name:    path.Base(clean),
		Size:    size,
		Mode:    mode,
		ModTime: time.Unix(mtime, 0).UTC(),
		IsDir:   mode.IsDir(),
	}, nil
}

func (s *croftSession) ReadDir(ctx context.Context, p string) ([]FileInfo, error) {
	clean, err := s.checkRead(p)
	if err != nil {
		return nil, err
	}
	script := `find "$1" -mindepth 1 -maxdepth 1 -exec stat -c '%s %f %n' {} +`
	res, err := s.runShell(ctx, script, nil, clean)
	if err != nil || res.ExitCode != 0 {
		return nil, status.Errorf(codes.NotFound, "readdir %s failed: %s", clean, strings.TrimSpace(res.Stderr))
	}
	var out []FileInfo
	prefix := strings.TrimSuffix(clean, "/") + "/"
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			continue
		}
		name := strings.TrimPrefix(parts[2], prefix)
		size, _ := strconv.ParseInt(parts[0], 10, 64)
		modeHex, _ := strconv.ParseUint(parts[1], 16, 32)
		mode := linuxModeToFileMode(uint32(modeHex))
		out = append(out, FileInfo{Name: name, Size: size, Mode: mode, IsDir: mode.IsDir()})
	}
	return out, nil
}

func (s *croftSession) Remove(ctx context.Context, p string) error {
	clean, err := s.checkWrite(p)
	if err != nil {
		return err
	}
	if clean == s.root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	script := `if [ -d "$1" ] && [ ! -L "$1" ]; then rmdir "$1"; else rm "$1"; fi`
	res, err := s.runShell(ctx, script, nil, clean)
	return mapShellErr(res, err)
}

func (s *croftSession) RemoveAll(ctx context.Context, p string) error {
	clean, err := s.checkWrite(p)
	if err != nil {
		return err
	}
	if clean == s.root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	res, err := s.runShell(ctx, `rm -rf "$1"`, nil, clean)
	return mapShellErr(res, err)
}

func (s *croftSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	clean, err := s.checkWrite(p)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o755
	}
	res, err := s.runShell(ctx, `mkdir -p "$1" && chmod "$2" "$1"`, nil, clean, fmt.Sprintf("%04o", perm.Perm()))
	return mapShellErr(res, err)
}

func (s *croftSession) Move(ctx context.Context, src, dst string) error {
	sClean, err := s.checkWrite(src)
	if err != nil {
		return err
	}
	dClean, err := s.checkWrite(dst)
	if err != nil {
		return err
	}
	res, err := s.runShell(ctx, `mv "$1" "$2"`, nil, sClean, dClean)
	return mapShellErr(res, err)
}

func (s *croftSession) Copy(ctx context.Context, src, dst string) error {
	sClean, err := s.checkRead(src)
	if err != nil {
		return err
	}
	dClean, err := s.checkWrite(dst)
	if err != nil {
		return err
	}
	res, err := s.runShell(ctx, `cp "$1" "$2"`, nil, sClean, dClean)
	return mapShellErr(res, err)
}

func (s *croftSession) Exec(ctx context.Context, spec ExecSpec, stdin <-chan []byte, out chan<- ExecFrame) (int, error) {
	cwd := spec.Cwd
	if cwd == "" {
		cwd = s.root
	}
	if _, err := s.checkRead(cwd); err != nil {
		return -1, err
	}
	var in bytes.Buffer
	for chunk := range stdin {
		in.Write(chunk)
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 10 * time.Minute
	}
	res, err := s.sb.Exec(ctx, sbx.ExecRequest{
		Command: spec.Command,
		Args:    spec.Args,
		Cwd:     cwd,
		Stdin:   in.Bytes(),
		Timeout: spec.Timeout,
	})
	if err != nil {
		return -1, err
	}
	frame := ExecFrame{Stdout: []byte(res.Stdout), Stderr: []byte(res.Stderr)}
	if !spec.SeparateStreams {
		frame.Stdout = append(frame.Stdout, []byte(res.Stderr)...)
		frame.Stderr = nil
	}
	if len(frame.Stdout) > 0 || len(frame.Stderr) > 0 {
		select {
		case out <- frame:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	return res.ExitCode, nil
}

// Bootstrap unpacks the tar stream in the Go service process and applies each
// entry via the sandbox WriteFile API. Tar is NEVER executed against the VM's
// own filesystem and every entry path is checked against the grant.
func (s *croftSession) Bootstrap(ctx context.Context, r io.Reader) (string, error) {
	tr := tar.NewReader(r)
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", status.Error(codes.InvalidArgument, "invalid tar stream")
		}
		entries++
		if entries > 50_000 {
			return "", status.Error(codes.ResourceExhausted, "too many tar entries")
		}
		name := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if name == "" {
			continue
		}
		target := path.Join(s.root, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			clean, err := s.checkWrite(target)
			if err != nil {
				return "", err
			}
			perm := fs.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o755
			}
			if err := s.mkdirAllNoCreateRoot(ctx, clean, perm); err != nil {
				return "", err
			}
		case tar.TypeReg, tar.TypeRegA:
			clean, err := s.checkWrite(target)
			if err != nil {
				return "", err
			}
			if err := s.mkdirParent(ctx, clean); err != nil {
				return "", err
			}
			data, err := io.ReadAll(io.LimitReader(tr, 64<<20))
			if err != nil {
				return "", err
			}
			perm := fs.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o644
			}
			if err := s.WriteFile(ctx, clean, data, perm); err != nil {
				return "", err
			}
		case tar.TypeSymlink:
			clean, err := s.checkWrite(target)
			if err != nil {
				return "", err
			}
			link := hdr.Linkname
			resolved := link
			if !strings.HasPrefix(link, "/") {
				resolved = path.Join(path.Dir(clean), link)
			}
			resolved = path.Clean(resolved)
			if resolved != s.root && !strings.HasPrefix(resolved, strings.TrimSuffix(s.root, "/")+"/") {
				return "", status.Error(codes.PermissionDenied, "tar symlink points outside workspace root")
			}
			if err := s.mkdirParent(ctx, clean); err != nil {
				return "", err
			}
			res, err := s.runShell(ctx, `ln -sfn "$1" "$2"`, nil, link, clean)
			if err := mapShellErr(res, err); err != nil {
				return "", err
			}
		default:
			return "", status.Errorf(codes.InvalidArgument, "unsupported tar entry type %d", hdr.Typeflag)
		}
	}
	st, err := s.Capture(ctx)
	if err != nil {
		return "", err
	}
	return st.Digest, nil
}

func (s *croftSession) mkdirAllNoCreateRoot(ctx context.Context, clean string, perm fs.FileMode) error {
	if clean == s.root {
		return nil
	}
	if err := s.mkdirParent(ctx, clean); err != nil {
		return err
	}
	return s.MkdirAll(ctx, clean, perm)
}

func (s *croftSession) mkdirParent(ctx context.Context, clean string) error {
	parent := path.Dir(clean)
	if parent == s.root || parent == "/" || parent == "." {
		return nil
	}
	if _, err := s.checkWrite(parent); err != nil {
		// Parent outside writable roots may already exist as a read-only dir.
		return nil
	}
	res, err := s.runShell(ctx, `mkdir -p "$1"`, nil, parent)
	return mapShellErr(res, err)
}

func (s *croftSession) rememberStateLocked(ws trace.WorkspaceState) (string, error) {
	digest, err := ws.Digest()
	if err != nil {
		return "", err
	}
	idBytes := make([]byte, 16)
	h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d-%d", digest, len(s.states), time.Now().UnixNano())))
	copy(idBytes, h[:16])
	id := hex.EncodeToString(idBytes)
	tok := StateToken{
		ID:         id,
		Digest:     digest,
		BaseDigest: s.baselineDigestLocked(),
		CreatedAt:  time.Now().UTC(),
	}
	s.states[id] = capturedState{ws: ws, token: tok}
	return id, nil
}

func (s *croftSession) baselineDigestLocked() string {
	if st, ok := s.states[s.baseline]; ok {
		return st.token.Digest
	}
	return ""
}

func (s *croftSession) Capture(ctx context.Context) (StateToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destroyed {
		return StateToken{}, status.Error(codes.FailedPrecondition, "session destroyed")
	}
	ws, err := s.sb.Capture(ctx)
	if err != nil {
		return StateToken{}, err
	}
	id, err := s.rememberStateLocked(ws)
	if err != nil {
		return StateToken{}, err
	}
	return s.states[id].token, nil
}

type changeProvider interface {
	Changes(context.Context, trace.WorkspaceState) ([]croftlib.Change, error)
}

func (s *croftSession) DiffSinceBaseline(ctx context.Context, base StateToken, maxLines int) (DiffResult, error) {
	s.mu.Lock()
	baseID := base.ID
	if baseID == "" {
		baseID = s.baseline
	}
	baseCS, ok := s.states[baseID]
	if !ok {
		s.mu.Unlock()
		return DiffResult{}, status.Error(codes.FailedPrecondition, "unknown base state token")
	}
	s.mu.Unlock()

	curWS, err := s.sb.Capture(ctx)
	if err != nil {
		return DiffResult{}, err
	}
	text, files, err := s.sb.Diff(ctx, baseCS.ws, maxLines)
	if err != nil {
		return DiffResult{}, err
	}
	absFiles := make([]string, 0, len(files))
	for _, f := range files {
		absFiles = append(absFiles, path.Join(s.root, f))
	}

	// Capture the post state into our token map for delta references.
	postID, err := func() (string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.rememberStateLocked(curWS)
	}()
	if err != nil {
		return DiffResult{}, err
	}
	s.mu.Lock()
	postCS := s.states[postID]
	baseTok := baseCS.token
	s.mu.Unlock()

	delta, err := s.buildDelta(ctx, baseCS.ws, curWS, baseTok, postCS.token)
	if err != nil {
		return DiffResult{}, err
	}
	return DiffResult{Diff: text, Files: absFiles, Delta: delta}, nil
}

func (s *croftSession) buildDelta(ctx context.Context, baseWS, postWS trace.WorkspaceState, baseTok, postTok StateToken) (SealedDelta, error) {
	delta := SealedDelta{
		Base:            baseTok,
		Post:            postTok,
		BaseImageDigest: baseTok.Digest,
		PostImageDigest: postTok.Digest,
		Entries:         []DeltaEntry{},
	}
	if cp, ok := s.sb.(changeProvider); ok {
		changes, err := cp.Changes(ctx, baseWS)
		if err != nil {
			return SealedDelta{}, err
		}
		for _, ch := range changes {
			abs := path.Join(s.root, ch.Path)
			if ch.Kind == croftlib.ChangeDelete {
				delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaDelete, Path: abs, Mode: ch.Mode})
				continue
			}
			if ch.IsDir {
				continue
			}
			if ch.Mode&fs.ModeSymlink != 0 {
				res, err := s.runShell(ctx, `readlink "$1"`, nil, abs)
				if err == nil && res.ExitCode == 0 {
					delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaWrite, Path: abs, Data: []byte(res.Stdout), Mode: ch.Mode})
				}
				continue
			}
			data, err := s.sb.ReadFile(ctx, abs)
			if err != nil {
				return SealedDelta{}, fmt.Errorf("read post-image for %s: %w", ch.Path, err)
			}
			delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaWrite, Path: abs, Data: data, Mode: ch.Mode})
		}
	}
	delta.Digest = digestDelta(delta)
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(delta.Digest))
	delta.Signature = hex.EncodeToString(mac.Sum(nil))
	return delta, nil
}

func (s *croftSession) Seal(ctx context.Context, state StateToken) (SealedDelta, error) {
	s.mu.Lock()
	baseID := s.baseline
	baseCS, okB := s.states[baseID]
	var postCS capturedState
	if state.ID == "" {
		// Seal latest captured state if caller did not name one.
		ids := make([]string, 0, len(s.states))
		for id := range s.states {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			postCS = s.states[ids[len(ids)-1]]
		}
	} else {
		var okP bool
		postCS, okP = s.states[state.ID]
		okB = okB && okP
	}
	s.mu.Unlock()
	if !okB || postCS.token.ID == "" {
		return SealedDelta{}, status.Error(codes.FailedPrecondition, "unknown state token")
	}
	return s.buildDelta(ctx, baseCS.ws, postCS.ws, baseCS.token, postCS.token)
}

func digestDelta(d SealedDelta) string {
	h := sha256.New()
	h.Write([]byte(d.Base.Digest))
	h.Write([]byte{0})
	h.Write([]byte(d.Post.Digest))
	h.Write([]byte{0})
	for _, e := range d.Entries {
		fmt.Fprintf(h, "%s\x00%s\x00%o\x00", e.Op, e.Path, uint32(e.Mode))
		h.Write(e.Data)
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func (s *croftSession) ApplyOut(ctx context.Context, delta SealedDelta, dryRun bool, paths []string) (ApplyOutResult, error) {
	res := ApplyOutResult{}
	filter := map[string]bool{}
	for _, p := range paths {
		filter[p] = true
	}
	seen := map[string]bool{}
	for _, e := range delta.Entries {
		if len(filter) > 0 && !filter[e.Path] {
			continue
		}
		if seen[e.Path] {
			continue
		}
		seen[e.Path] = true
		// apply_out preview checks the session grant; the host's harness guards
		// and approvals are applied separately on the host.
		if s.grant.WriteAllowed(e.Path) {
			res.Allowed = append(res.Allowed, e.Path)
		} else {
			res.Denied = append(res.Denied, e.Path)
		}
	}
	return res, nil
}

func (s *croftSession) Pause(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == WorldReclaimed {
		return WorldInfo{}, status.Error(codes.FailedPrecondition, "world reclaimed")
	}
	s.state = WorldPaused
	return WorldInfo{ID: s.id, State: s.state, ExpiresAt: s.expiresAt}, nil
}

func (s *croftSession) Resume(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == WorldReclaimed {
		return WorldInfo{}, status.Error(codes.FailedPrecondition, "world reclaimed")
	}
	s.state = WorldActive
	return WorldInfo{ID: s.id, State: s.state, ExpiresAt: s.expiresAt}, nil
}

func (s *croftSession) Checkpoint(ctx context.Context) (WorldInfo, error) {
	st, err := s.Capture(ctx)
	if err != nil {
		return WorldInfo{}, err
	}
	s.mu.Lock()
	s.state = WorldSnapshotted
	s.mu.Unlock()
	return WorldInfo{ID: s.id, State: WorldSnapshotted, StateDigest: st.Digest, ExpiresAt: s.expiresAt}, nil
}

func (s *croftSession) Reclaim(ctx context.Context) (WorldInfo, error) {
	if err := s.Destroy(ctx); err != nil {
		return WorldInfo{}, err
	}
	return WorldInfo{ID: s.id, State: WorldReclaimed}, nil
}

func linuxModeToFileMode(h uint32) fs.FileMode {
	mode := fs.FileMode(h & 0o777)
	if h&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if h&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if h&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	switch h & 0o170000 {
	case 0o040000:
		mode |= fs.ModeDir
	case 0o120000:
		mode |= fs.ModeSymlink
	case 0o010000:
		mode |= fs.ModeNamedPipe
	case 0o140000:
		mode |= fs.ModeSocket
	case 0o020000, 0o060000:
		mode |= fs.ModeDevice
	}
	return mode
}

func mapCroftErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "no such file") || strings.Contains(msg, "not found") {
		return status.Error(codes.NotFound, msg)
	}
	if strings.Contains(msg, "permission denied") {
		return status.Error(codes.PermissionDenied, msg)
	}
	return err
}

func mapShellErr(res sbx.ExecResult, err error) error {
	if err != nil {
		return mapCroftErr(err)
	}
	if res.ExitCode != 0 {
		return status.Errorf(codes.Internal, "command failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}
