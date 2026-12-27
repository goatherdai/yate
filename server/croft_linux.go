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
	"strings"
	"sync"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	croftlib "github.com/goatherdai/croft"
	trace "github.com/goatherdai/goatherd-kernel"
	sbx "github.com/goatherdai/goatherd-runtime/sandbox"
	croftadapter "github.com/goatherdai/goatherd-runtime/sandbox/croft"
	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CroftConfig configures the Linux-side driver that owns containerd via croft.
type CroftConfig struct {
	Address     string // VM-local containerd socket (unix:///run/containerd/containerd.sock)
	Namespace   string // base containerd namespace; each session gets a child namespace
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

	cdcMu    sync.Mutex
	cdc      *containerd.Client
	createMu sync.Mutex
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

func (d *CroftDriver) containerdClient() (*containerd.Client, error) {
	d.cdcMu.Lock()
	defer d.cdcMu.Unlock()
	if d.cdc != nil {
		return d.cdc, nil
	}
	c, err := containerd.New(d.cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("connect to containerd socket: %w", err)
	}
	d.cdc = c
	return d.cdc, nil
}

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
		ServiceVersion:      yateproto.ServiceVersion,
		ProtocolVersion:     yateproto.ProtocolVersion,
		ImageDigest:         digest,
		DaemonVersion:       "containerd",
		EnforcementEvidence: yateproto.EnforcementEvidence,
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
	}, nil
}

func (d *CroftDriver) Capabilities(ctx context.Context) (CapabilitiesInfo, error) {
	return CapabilitiesInfo{
		EnforcementEvidence: yateproto.EnforcementEvidence,
		WorldState:          WorldActive,
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
		ServiceVersion:  yateproto.ServiceVersion,
		ProtocolVersion: yateproto.ProtocolVersion,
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

	low, err := LowerGrantToOCI(g, d.cfg.Image, d.cfg.Address, d.cfg.Namespace, fifoDir, stagingDir)
	if err != nil {
		_ = os.RemoveAll(fifoDir)
		_ = os.RemoveAll(stagingDir)
		return nil, err
	}
	low.AdapterConfig.Snapshotter = d.cfg.Snapshotter

	sb, err := sbx.OpenSandbox(croftadapter.BackendName, low.AdapterConfig)
	if err != nil {
		_ = os.RemoveAll(fifoDir)
		_ = os.RemoveAll(stagingDir)
		return nil, fmt.Errorf("open croft sandbox: %w", err)
	}
	keySum := sha256.Sum256([]byte(sessionID + time.Now().String()))
	key := make([]byte, len(keySum))
	copy(key, keySum[:])

	return &croftSession{
		driver:     d,
		id:         sessionID,
		grant:      g,
		root:       g.Root,
		sb:         sb,
		croftNS:    d.cfg.Namespace,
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
	driver     *CroftDriver
	id         string
	grant      grant.Grant
	root       string
	sb         sbx.Sandbox
	croftNS    string
	states     map[string]capturedState
	baseline   string
	fifoDir    string
	stagingDir string
	hmacKey    []byte
	expiresAt  time.Time
	state      WorldState
	created    bool
	destroyed  bool
	sandboxID  string // croft.sandbox label value; stable across generation restarts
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
	// Serialize session creates so the new croft.sandbox container in the
	// namespace can be identified unambiguously for openat2 root binding.
	s.driver.createMu.Lock()
	cdc, err := s.driver.containerdClient()
	if err != nil {
		s.driver.createMu.Unlock()
		return err
	}
	nsCtx := namespaces.WithNamespace(ctx, s.croftNS)
	before := map[string]bool{}
	if cs, err := cdc.Containers(nsCtx); err == nil {
		for _, c := range cs {
			before[c.ID()] = true
		}
	}
	err = s.sb.Create(ctx, sbx.SandboxSpec{Timeout: 5 * time.Minute})
	if err == nil {
		if cs, cerr := cdc.Containers(nsCtx); cerr == nil {
			for _, c := range cs {
				if before[c.ID()] {
					continue
				}
				if labels, lerr := c.Labels(nsCtx); lerr == nil && labels["croft.sandbox"] != "" {
					s.sandboxID = labels["croft.sandbox"]
					break
				}
			}
		}
	}
	s.driver.createMu.Unlock()
	if err != nil {
		return err
	}
	if s.sandboxID == "" {
		return status.Error(codes.Internal, "could not identify session sandbox for guard binding")
	}
	s.created = true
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

	// Bound cleanup so a wedged shim or containerd call cannot block session
	// teardown indefinitely, and let cleanup outlive a cancelled caller ctx.
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	if releaser, ok := s.sb.(interface {
		ReleaseState(context.Context, trace.WorkspaceState) error
	}); ok {
		for _, st := range states {
			_ = releaser.ReleaseState(dctx, st.ws)
		}
	}
	err := s.sb.Destroy(dctx)
	_ = os.RemoveAll(s.fifoDir)
	_ = os.RemoveAll(s.stagingDir)
	s.state = WorldReclaimed
	return err
}

// withGuard opens a fresh openat2 guard rooted at the live container's
// workspace directory. Opening a fresh fd pair per operation is cheap
// (microseconds) and avoids stale mount-namespace handles after a container
// restart or Apply rebind.
func (s *croftSession) withGuard(ctx context.Context) (*ContainerGuard, error) {
	cdc, err := s.driver.containerdClient()
	if err != nil {
		return nil, err
	}
	nsCtx := namespaces.WithNamespace(ctx, s.croftNS)
	containers, err := cdc.Containers(nsCtx)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	var pid uint32
	diag := []string{}
	for _, c := range containers {
		labels, err := c.Labels(nsCtx)
		if err != nil || labels["croft.sandbox"] != s.sandboxID {
			continue
		}
		task, err := c.Task(nsCtx, nil)
		if err != nil || task == nil {
			diag = append(diag, fmt.Sprintf("container %s task err=%v", c.ID(), err))
			continue
		}
		st, err := task.Status(nsCtx)
		if err != nil || st.Status != containerd.Running {
			diag = append(diag, fmt.Sprintf("container %s status=%v err=%v", c.ID(), st.Status, err))
			continue
		}
		pid = task.Pid()
		break
	}
	if pid == 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "no running workspace container found (sandbox %s: %s)",
			s.sandboxID, strings.Join(diag, "; "))
	}
	fd, err := OpenContainerWorkspaceRoot(fmt.Sprintf("/proc/%d/root", pid), s.root)
	if err != nil {
		return nil, err
	}
	return NewContainerGuard(fd, s.grant), nil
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

func (s *croftSession) ReadFile(ctx context.Context, p string) ([]byte, error) {
	if _, err := s.checkRootContainment(p); err != nil {
		return nil, err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return g.ReadFile(p)
}

func (s *croftSession) WriteFile(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	if _, err := s.checkRootContainment(p); err != nil {
		return err
	}
	if err := CheckGrantWrite(s.grant, p); err != nil {
		return err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.WriteFile(p, data, perm)
}

func (s *croftSession) Append(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	if _, err := s.checkRootContainment(p); err != nil {
		return err
	}
	if err := CheckGrantWrite(s.grant, p); err != nil {
		return err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.Append(p, data, perm)
}

func (s *croftSession) ReadRange(ctx context.Context, p string, offset, length int64) ([]byte, error) {
	if _, err := s.checkRootContainment(p); err != nil {
		return nil, err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return g.ReadRange(p, offset, length)
}

func (s *croftSession) Stat(ctx context.Context, p string, follow bool) (FileInfo, error) {
	if _, err := s.checkRootContainment(p); err != nil {
		return FileInfo{}, err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return FileInfo{}, err
	}
	defer g.Close()
	return g.Stat(p, follow)
}

func (s *croftSession) ReadDir(ctx context.Context, p string) ([]FileInfo, error) {
	if _, err := s.checkRootContainment(p); err != nil {
		return nil, err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return g.ReadDir(p)
}

func (s *croftSession) Remove(ctx context.Context, p string) error {
	if _, err := s.checkRootContainment(p); err != nil {
		return err
	}
	if p == s.root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.Remove(p)
}

func (s *croftSession) RemoveAll(ctx context.Context, p string) error {
	if _, err := s.checkRootContainment(p); err != nil {
		return err
	}
	if p == s.root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.RemoveAll(p)
}

func (s *croftSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	if _, err := s.checkRootContainment(p); err != nil {
		return err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.MkdirAll(p, perm)
}

func (s *croftSession) Move(ctx context.Context, src, dst string) error {
	if _, err := s.checkRootContainment(src); err != nil {
		return err
	}
	if _, err := s.checkRootContainment(dst); err != nil {
		return err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.Move(src, dst)
}

func (s *croftSession) Copy(ctx context.Context, src, dst string) error {
	if _, err := s.checkRootContainment(src); err != nil {
		return err
	}
	if _, err := s.checkRootContainment(dst); err != nil {
		return err
	}
	g, err := s.withGuard(ctx)
	if err != nil {
		return err
	}
	defer g.Close()
	return g.Copy(src, dst)
}

func (s *croftSession) Exec(ctx context.Context, spec ExecSpec, stdin <-chan []byte, out chan<- ExecFrame) (int, error) {
	cwd := spec.Cwd
	if cwd == "" {
		cwd = s.root
	}
	if _, err := s.checkRootContainment(cwd); err != nil {
		return -1, err
	}
	var in bytes.Buffer
	for {
		select {
		case chunk, ok := <-stdin:
			if !ok {
				goto run
			}
			in.Write(chunk)
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}

run:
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
// entry via openat2-rooted operations inside the container. Tar is NEVER
// executed against the VM's own filesystem and every entry is grant-checked.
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
			if err := CheckGrantWrite(s.grant, target); err != nil {
				return "", err
			}
			perm := fs.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o755
			}
			if target != s.root {
				if err := s.MkdirAll(ctx, target, perm); err != nil {
					return "", err
				}
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := CheckGrantWrite(s.grant, target); err != nil {
				return "", err
			}
			data, err := io.ReadAll(io.LimitReader(tr, 64<<20))
			if err != nil {
				return "", err
			}
			if err := s.ensureParentDirs(ctx, target); err != nil {
				return "", err
			}
			perm := fs.FileMode(hdr.Mode).Perm()
			if perm == 0 {
				perm = 0o644
			}
			if err := s.WriteFile(ctx, target, data, perm); err != nil {
				return "", err
			}
		case tar.TypeSymlink:
			if err := CheckGrantWrite(s.grant, target); err != nil {
				return "", err
			}
			if err := s.ensureParentDirs(ctx, target); err != nil {
				return "", err
			}
			g, err := s.withGuard(ctx)
			if err != nil {
				return "", err
			}
			serr := g.Symlink(hdr.Linkname, target)
			g.Close()
			if serr != nil {
				return "", serr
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

func (s *croftSession) ensureParentDirs(ctx context.Context, target string) error {
	parent := path.Dir(target)
	if parent == s.root || parent == "/" || parent == "." {
		return nil
	}
	return s.MkdirAll(ctx, parent, 0o755)
}

func (s *croftSession) rememberStateLocked(ws trace.WorkspaceState) (string, error) {
	digest, err := ws.Digest()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d-%d", digest, len(s.states), time.Now().UnixNano())))
	id := hex.EncodeToString(h[:16])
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

	s.mu.Lock()
	postID, err := s.rememberStateLocked(curWS)
	if err != nil {
		s.mu.Unlock()
		return DiffResult{}, err
	}
	postCS := s.states[postID]
	s.mu.Unlock()

	delta, err := s.buildDelta(ctx, baseCS.ws, baseCS.token, postCS.token)
	if err != nil {
		return DiffResult{}, err
	}
	return DiffResult{Diff: text, Files: absFiles, Delta: delta}, nil
}

func (s *croftSession) buildDelta(ctx context.Context, baseWS trace.WorkspaceState, baseTok, postTok StateToken) (SealedDelta, error) {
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
				g, gerr := s.withGuard(ctx)
				if gerr != nil {
					return SealedDelta{}, gerr
				}
				link, rerr := g.Readlink(abs)
				g.Close()
				if rerr != nil {
					return SealedDelta{}, rerr
				}
				delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaWrite, Path: abs, Data: []byte(link), Mode: ch.Mode})
				continue
			}
			data, err := s.ReadFile(ctx, abs)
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
		ids := make([]string, 0, len(s.states))
		for id := range s.states {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			postCS = s.states[ids[len(ids)-1]]
		}
	} else {
		_, okP := s.states[state.ID]
		if !okP {
			s.mu.Unlock()
			return SealedDelta{}, status.Error(codes.FailedPrecondition, "unknown state token")
		}
	}
	s.mu.Unlock()
	if !okB {
		return SealedDelta{}, status.Error(codes.FailedPrecondition, "baseline state missing")
	}
	// croft's Changes compares a captured state against the current active
	// layer, so Seal seals from baseline to the current workspace state.
	curWS, err := s.sb.Capture(ctx)
	if err != nil {
		return SealedDelta{}, err
	}
	s.mu.Lock()
	postID, err := s.rememberStateLocked(curWS)
	if err != nil {
		s.mu.Unlock()
		return SealedDelta{}, err
	}
	postCS = s.states[postID]
	s.mu.Unlock()
	return s.buildDelta(ctx, baseCS.ws, baseCS.token, postCS.token)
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
