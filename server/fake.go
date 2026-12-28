package server

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const fakeMaxSymlinks = 40

// FakeDriver is an in-memory implementation of Driver for cross-platform
// client and contract tests. It enforces the same lexical grant paths as the
// service; the Linux driver adds symlink-safe openat2 resolution on top.
type FakeDriver struct {
	mu            sync.Mutex
	imageDigest   string
	daemonVersion string
	sessions      map[string]*fakeSession
}

// NewFakeDriver creates a fake driver attesting to imageDigest.
func NewFakeDriver(imageDigest string) *FakeDriver {
	return &FakeDriver{
		imageDigest:   imageDigest,
		daemonVersion: "fake-containerd/1.7.0",
		sessions:      map[string]*fakeSession{},
	}
}

var _ Driver = (*FakeDriver)(nil)

func (d *FakeDriver) Probe(ctx context.Context, imageDigest string) (ProbeInfo, error) {
	if imageDigest != "" && imageDigest != d.imageDigest {
		return ProbeInfo{}, status.Error(codes.FailedPrecondition, "image digest not available")
	}
	return ProbeInfo{
		ServiceVersion:      yateproto.ServiceVersion,
		ProtocolVersion:     "yate.v1",
		ImageDigest:         d.imageDigest,
		DaemonVersion:       d.daemonVersion,
		EnforcementEvidence: "ContainContained",
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
	}, nil
}

func (d *FakeDriver) Capabilities(ctx context.Context) (CapabilitiesInfo, error) {
	return CapabilitiesInfo{
		EnforcementEvidence: "ContainContained",
		WorldState:          WorldActive,
		Capabilities: []string{
			CapabilityFiles, CapabilityStreamingExec, CapabilityBootstrap,
			CapabilityCapture, CapabilityRetainedWorld, CapabilityCheckpoint,
			CapabilitySealedArtifacts, CapabilityEnforcementAudit,
		},
		ServiceVersion:  yateproto.ServiceVersion,
		ProtocolVersion: "yate.v1",
	}, nil
}

func (d *FakeDriver) Open(ctx context.Context, sessionID string, g grant.Grant) (Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.sessions[sessionID]; exists {
		return nil, errors.New("duplicate session id")
	}
	s := &fakeSession{
		id:        sessionID,
		grant:     g,
		files:     map[string]*fakeFile{g.Root: {mode: fs.ModeDir | 0o755, isDir: true}},
		snapshots: map[string]map[string]*fakeFile{},
		state:     WorldActive,
	}
	// Seed declared writable roots (and their parent chain) as directories,
	// mirroring a container rootfs whose workspace tree is pre-created.
	for _, w := range g.WritableRoots {
		cur := w
		for cur != g.Root && underRoot(g.Root, cur) {
			if _, ok := s.files[cur]; !ok {
				s.files[cur] = &fakeFile{mode: fs.ModeDir | 0o755, isDir: true}
			}
			cur = path.Dir(cur)
		}
	}
	base, _ := s.captureLocked()
	s.baseline = base
	d.sessions[sessionID] = s
	return s, nil
}

type fakeFile struct {
	data    []byte
	mode    fs.FileMode
	modTime time.Time
	isDir   bool
	symlink string
}

type fakeSession struct {
	id        string
	grant     grant.Grant
	files     map[string]*fakeFile
	baseline  StateToken
	snapshots map[string]map[string]*fakeFile
	state     WorldState
	created   bool
	mu        sync.Mutex
}

var _ Session = (*fakeSession)(nil)

func (s *fakeSession) ID() string         { return s.id }
func (s *fakeSession) Grant() grant.Grant { return s.grant }
func (s *fakeSession) Workdir() string    { return s.grant.Root }

func (s *fakeSession) Create(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created = true
	return nil
}

func (s *fakeSession) Destroy(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files = map[string]*fakeFile{}
	s.snapshots = map[string]map[string]*fakeFile{}
	s.state = WorldReclaimed
	return nil
}

// resolve walks path components under the grant root, following symlinks with
// a step cap and refusing any target outside the root.
func (s *fakeSession) resolve(p string, followFinal bool) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\\") {
		return "", status.Error(codes.InvalidArgument, "invalid path")
	}
	root := s.grant.Root
	if p != root && !underRoot(root, p) {
		return "", status.Error(codes.PermissionDenied, "path outside grant root")
	}
	cur := root
	rel := strings.TrimPrefix(p, root)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return root, nil
	}
	parts := strings.Split(rel, "/")
	links := 0
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", status.Error(codes.PermissionDenied, "path traversal refused")
		}
		next := path.Join(cur, part)
		if next != root && !underRoot(root, next) {
			return "", status.Error(codes.PermissionDenied, "path outside grant root")
		}
		f, ok := s.files[next]
		if ok && f.symlink != "" && (followFinal || i < len(parts)-1) {
			links++
			if links > fakeMaxSymlinks {
				return "", status.Error(codes.PermissionDenied, "too many symlinks")
			}
			target := f.symlink
			if !strings.HasPrefix(target, "/") {
				target = path.Join(cur, target)
			}
			target = path.Clean(target)
			if target != root && !underRoot(root, target) {
				return "", status.Error(codes.PermissionDenied, "symlink escape refused")
			}
			// Resolve the symlink target first, then continue with remaining parts.
			remaining := append([]string(nil), parts[i+1:]...)
			joined := target
			if len(remaining) > 0 {
				joined = target + "/" + strings.Join(remaining, "/")
			}
			return s.resolve(joined, followFinal)
		}
		cur = next
	}
	return cur, nil
}

func (s *fakeSession) writeAllowed(p string) error {
	if !s.grant.WriteAllowed(p) {
		return status.Error(codes.PermissionDenied, "path outside grant writable roots or denied")
	}
	return nil
}

func (s *fakeSession) ReadFile(ctx context.Context, p string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, true)
	if err != nil {
		return nil, err
	}
	f, ok := s.files[resolved]
	if !ok || f.isDir {
		return nil, status.Error(codes.NotFound, "file not found")
	}
	return append([]byte(nil), f.data...), nil
}

func (s *fakeSession) WriteFile(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, false)
	if err != nil {
		return err
	}
	if err := s.writeAllowed(resolved); err != nil {
		return err
	}
	// Sandbox.WriteFile contract: create missing parent directories (mode
	// 0755) just as croft's mkdir -p staging does.
	dir := path.Dir(resolved)
	var missing []string
	for cur := dir; cur != s.grant.Root && underRoot(s.grant.Root, cur); cur = path.Dir(cur) {
		if pf, ok := s.files[cur]; ok {
			if !pf.isDir {
				return status.Error(codes.FailedPrecondition, "parent component is not a directory")
			}
			break
		}
		missing = append(missing, cur)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		s.files[missing[i]] = &fakeFile{mode: fs.ModeDir | 0o755, isDir: true, modTime: time.Now().UTC()}
	}
	if perm == 0 {
		perm = 0o644
	}
	s.files[resolved] = &fakeFile{
		data:    append([]byte(nil), data...),
		mode:    perm.Perm(),
		modTime: time.Now().UTC(),
	}
	return nil
}

func (s *fakeSession) Append(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, true)
	if err != nil {
		return err
	}
	if err := s.writeAllowed(resolved); err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o644
	}
	f, ok := s.files[resolved]
	if !ok {
		s.files[resolved] = &fakeFile{data: append([]byte(nil), data...), mode: perm.Perm(), modTime: time.Now().UTC()}
		return nil
	}
	if f.isDir || f.symlink != "" {
		return status.Error(codes.FailedPrecondition, "cannot append to directory or symlink")
	}
	f.data = append(f.data, data...)
	f.modTime = time.Now().UTC()
	return nil
}

func (s *fakeSession) ReadRange(ctx context.Context, p string, offset, length int64) ([]byte, error) {
	data, err := s.ReadFile(ctx, p)
	if err != nil {
		return nil, err
	}
	if offset >= int64(len(data)) || length == 0 {
		return nil, nil
	}
	end := offset + length
	if length < 0 || end > int64(len(data)) {
		end = int64(len(data))
	}
	return append([]byte(nil), data[offset:end]...), nil
}

func (s *fakeSession) Stat(ctx context.Context, p string, follow bool) (FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, follow)
	if err != nil {
		return FileInfo{}, err
	}
	f, ok := s.files[resolved]
	if !ok {
		return FileInfo{}, status.Error(codes.NotFound, "not found")
	}
	return FileInfo{
		Name:    path.Base(p),
		Size:    int64(len(f.data)),
		Mode:    f.mode,
		ModTime: f.modTime,
		IsDir:   f.isDir,
	}, nil
}

func (s *fakeSession) ReadDir(ctx context.Context, p string) ([]FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, true)
	if err != nil {
		return nil, err
	}
	dir, ok := s.files[resolved]
	if !ok || !dir.isDir {
		return nil, status.Error(codes.NotFound, "directory not found")
	}
	prefix := strings.TrimSuffix(resolved, "/") + "/"
	out := []FileInfo{}
	for name, f := range s.files {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(name, prefix)
		if strings.Contains(rel, "/") {
			continue
		}
		out = append(out, FileInfo{
			Name:    path.Base(name),
			Size:    int64(len(f.data)),
			Mode:    f.mode,
			ModTime: f.modTime,
			IsDir:   f.isDir,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *fakeSession) Remove(ctx context.Context, p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, false)
	if err != nil {
		return err
	}
	if resolved == s.grant.Root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	if err := s.writeAllowed(resolved); err != nil {
		return err
	}
	f, ok := s.files[resolved]
	if !ok {
		return status.Error(codes.NotFound, "not found")
	}
	if f.isDir {
		prefix := resolved + "/"
		for name := range s.files {
			if strings.HasPrefix(name, prefix) {
				return status.Error(codes.FailedPrecondition, "directory not empty")
			}
		}
	}
	delete(s.files, resolved)
	return nil
}

func (s *fakeSession) RemoveAll(ctx context.Context, p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, false)
	if err != nil {
		return err
	}
	if resolved == s.grant.Root {
		return status.Error(codes.PermissionDenied, "refusing to remove root")
	}
	if err := s.writeAllowed(resolved); err != nil {
		return err
	}
	prefix := resolved + "/"
	for name := range s.files {
		if name == resolved || strings.HasPrefix(name, prefix) {
			delete(s.files, name)
		}
	}
	return nil
}

func (s *fakeSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, err := s.resolve(p, true)
	if err != nil {
		return err
	}
	if err := s.writeAllowed(resolved); err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o755
	}
	cur := s.grant.Root
	for _, seg := range strings.Split(strings.TrimPrefix(resolved, s.grant.Root+"/"), "/") {
		if seg == "" {
			continue
		}
		cur = path.Join(cur, seg)
		f, ok := s.files[cur]
		if ok && !f.isDir {
			return status.Error(codes.FailedPrecondition, "path component is not a directory")
		}
		if !ok {
			s.files[cur] = &fakeFile{mode: fs.ModeDir | perm.Perm(), isDir: true, modTime: time.Now().UTC()}
		}
	}
	return nil
}

func (s *fakeSession) Move(ctx context.Context, src, dst string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, err := s.resolve(src, false)
	if err != nil {
		return err
	}
	to, err := s.resolve(dst, false)
	if err != nil {
		return err
	}
	if err := s.writeAllowed(to); err != nil {
		return err
	}
	f, ok := s.files[from]
	if !ok {
		return status.Error(codes.NotFound, "source not found")
	}
	if f.isDir {
		return status.Error(codes.FailedPrecondition, "fake does not move directories")
	}
	s.files[to] = f
	delete(s.files, from)
	return nil
}

func (s *fakeSession) Copy(ctx context.Context, src, dst string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, err := s.resolve(src, true)
	if err != nil {
		return err
	}
	to, err := s.resolve(dst, false)
	if err != nil {
		return err
	}
	if err := s.writeAllowed(to); err != nil {
		return err
	}
	f, ok := s.files[from]
	if !ok || f.isDir {
		return status.Error(codes.NotFound, "source not found")
	}
	clone := *f
	clone.data = append([]byte(nil), f.data...)
	clone.modTime = time.Now().UTC()
	s.files[to] = &clone
	return nil
}

// Exec is a deterministic stand-in for a shell: it implements a small set of
// commands and streams their output so the gRPC framing and cancellation can
// be exercised without spawning an OS process.
func (s *fakeSession) Exec(ctx context.Context, spec ExecSpec, stdin <-chan []byte, out chan<- ExecFrame) (int, error) {
	var input bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case chunk, ok := <-stdin:
				if !ok {
					return
				}
				input.Write(chunk)
			case <-ctx.Done():
				return
			}
		}
	}()

	script := ""
	if len(spec.Args) >= 2 && spec.Args[0] == "-c" {
		script = strings.TrimSpace(spec.Args[1])
	}
	emit := func(stdout, stderr []byte) error {
		if len(stdout) == 0 && len(stderr) == 0 {
			return nil
		}
		f := ExecFrame{Stdout: stdout, Stderr: stderr}
		if !spec.SeparateStreams {
			f.Stderr = nil
			f.Stdout = append(append([]byte(nil), stdout...), stderr...)
		}
		select {
		case out <- f:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	code := 0
	switch {
	case script == "":
		_ = emit([]byte(fmt.Sprintf("fake exec: %s %v\n", spec.Command, spec.Args)), nil)
	case strings.HasPrefix(script, "exit "):
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(script, "exit ")))
		if err != nil {
			code = 2
			_ = emit(nil, []byte("invalid exit code\n"))
		} else {
			code = n
		}
	case script == "pwd":
		_ = emit([]byte(spec.Cwd+"\n"), nil)
	case strings.HasPrefix(script, "sleep "):
		d := time.Second
		if s, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(script, "sleep ")), 64); err == nil {
			d = time.Duration(s * float64(time.Second))
		}
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	case strings.HasPrefix(script, "echo ") && strings.Contains(script, ">&2"):
		msg := strings.TrimSuffix(strings.TrimPrefix(script, "echo "), ">&2")
		_ = emit(nil, []byte(strings.Trim(msg, "\"'")+"\n"))
	case strings.HasPrefix(script, "echo "):
		_ = emit([]byte(strings.Trim(strings.TrimPrefix(script, "echo "), "\"'")+"\n"), nil)
	case strings.HasPrefix(script, "cat "):
		p := strings.TrimSpace(strings.TrimPrefix(script, "cat "))
		if p == "-" {
			<-done
			_ = emit(input.Bytes(), nil)
		} else {
			s.mu.Lock()
			resolved, err := s.resolve(p, true)
			var data []byte
			if err == nil {
				if f, ok := s.files[resolved]; ok {
					data = append([]byte(nil), f.data...)
				} else {
					err = status.Error(codes.NotFound, "file not found")
				}
			}
			s.mu.Unlock()
			if err != nil {
				code = 1
				_ = emit(nil, []byte(err.Error()+"\n"))
			} else {
				_ = emit(data, nil)
			}
		}
	default:
		// Drain stdin and echo it back for round-trip tests.
		<-done
		_ = emit([]byte(fmt.Sprintf("fake exec: %s\n", script)), input.Bytes())
	}
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	return code, nil
}

func (s *fakeSession) Bootstrap(ctx context.Context, r io.Reader) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		p := path.Join(s.grant.Root, path.Clean("/"+hdr.Name))
		if p != s.grant.Root && !underRoot(s.grant.Root, p) {
			return "", status.Error(codes.PermissionDenied, "bootstrap path escapes root")
		}
		if err := s.writeAllowed(p); err != nil {
			return "", err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			s.files[p] = &fakeFile{mode: fs.ModeDir | fs.FileMode(hdr.Mode), isDir: true}
		case tar.TypeReg, tar.TypeRegA:
			data, err := io.ReadAll(tr)
			if err != nil {
				return "", err
			}
			dir := path.Dir(p)
			for cur := dir; cur != s.grant.Root && underRoot(s.grant.Root, cur); cur = path.Dir(cur) {
				if _, ok := s.files[cur]; !ok {
					s.files[cur] = &fakeFile{mode: fs.ModeDir | 0o755, isDir: true}
				}
			}
			s.files[p] = &fakeFile{data: data, mode: fs.FileMode(hdr.Mode), modTime: time.Now().UTC()}
		case tar.TypeSymlink:
			s.files[p] = &fakeFile{mode: fs.ModeSymlink | 0o777, symlink: hdr.Linkname}
		default:
			return "", status.Errorf(codes.InvalidArgument, "unsupported tar entry type %d", hdr.Typeflag)
		}
	}
	st, err := s.captureLocked()
	if err != nil {
		return "", err
	}
	return st.Digest, nil
}

func cloneFiles(in map[string]*fakeFile) map[string]*fakeFile {
	out := make(map[string]*fakeFile, len(in))
	for k, v := range in {
		cp := *v
		cp.data = append([]byte(nil), v.data...)
		out[k] = &cp
	}
	return out
}

func (s *fakeSession) captureLocked() (StateToken, error) {
	names := make([]string, 0, len(s.files))
	for k := range s.files {
		names = append(names, k)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, k := range names {
		f := s.files[k]
		fmt.Fprintf(h, "%s\x00%o\x00%s\x00", k, uint32(f.mode), f.symlink)
		if !f.isDir {
			_, _ = h.Write(f.data)
		}
		h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))
	digest := "sha256:" + sum
	st := StateToken{
		ID:         "fake-state-" + sum[:16],
		Digest:     digest,
		BaseDigest: s.baseline.Digest,
		CreatedAt:  time.Now().UTC(),
	}
	s.snapshots[st.ID] = cloneFiles(s.files)
	return st, nil
}

func (s *fakeSession) Capture(ctx context.Context) (StateToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.captureLocked()
}

func (s *fakeSession) deltaLocked(base StateToken, post StateToken) (SealedDelta, []string, string) {
	before := s.snapshots[base.ID]
	if before == nil {
		before = s.snapshots[s.baseline.ID]
	}
	if before == nil {
		before = map[string]*fakeFile{}
	}
	after := s.files
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	delta := SealedDelta{
		Base:            base,
		Post:            post,
		BaseImageDigest: "fake:image:" + base.Digest,
		PostImageDigest: "fake:image:" + post.Digest,
	}
	var diff strings.Builder
	files := []string{}
	for _, k := range names {
		b, okB := before[k]
		a, okA := after[k]
		if okB && okA && bytes.Equal(b.data, a.data) && b.mode == a.mode && b.symlink == a.symlink {
			continue
		}
		files = append(files, k)
		fmt.Fprintf(&diff, "--- a/%s\n+++ b/%s\n", strings.TrimPrefix(k, s.grant.Root+"/"), strings.TrimPrefix(k, s.grant.Root+"/"))
		if !okA {
			delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaDelete, Path: k, Mode: b.mode})
		} else {
			delta.Entries = append(delta.Entries, DeltaEntry{Op: DeltaWrite, Path: k, Data: append([]byte(nil), a.data...), Mode: a.mode})
		}
	}
	h := sha256.New()
	h.Write([]byte(base.Digest))
	h.Write([]byte(post.Digest))
	for _, e := range delta.Entries {
		fmt.Fprintf(h, "%s\x00%s\x00%o\x00", e.Op, e.Path, uint32(e.Mode))
		h.Write(e.Data)
		h.Write([]byte{0})
	}
	delta.Digest = "sha256:" + hex.EncodeToString(h.Sum(nil))
	delta.Signature = "fake:" + delta.Digest
	return delta, files, diff.String()
}

func (s *fakeSession) DiffSinceBaseline(ctx context.Context, base StateToken, maxLines int) (DiffResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.captureLocked()
	if err != nil {
		return DiffResult{}, err
	}
	if base.ID == "" {
		base = s.baseline
	}
	delta, files, diff := s.deltaLocked(base, cur)
	if maxLines > 0 {
		lines := strings.Split(strings.TrimSuffix(diff, "\n"), "\n")
		if len(lines) > maxLines {
			diff = strings.Join(lines[:maxLines], "\n") + "\n"
		}
	}
	return DiffResult{Diff: diff, Files: files, Delta: delta}, nil
}

func (s *fakeSession) Seal(ctx context.Context, state StateToken) (SealedDelta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state.ID == "" {
		var err error
		state, err = s.captureLocked()
		if err != nil {
			return SealedDelta{}, err
		}
	}
	delta, _, _ := s.deltaLocked(s.baseline, state)
	return delta, nil
}

func (s *fakeSession) ApplyOut(ctx context.Context, delta SealedDelta, dryRun bool, paths []string) (ApplyOutResult, error) {
	var out ApplyOutResult
	if len(paths) == 0 {
		for _, e := range delta.Entries {
			paths = append(paths, e.Path)
		}
	}
	for _, p := range paths {
		if s.grant.WriteAllowed(p) && underRoot(s.grant.Root, p) {
			out.Allowed = append(out.Allowed, p)
		} else {
			out.Denied = append(out.Denied, p)
		}
	}
	return out, nil
}

func (s *fakeSession) Pause(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = WorldPaused
	return WorldInfo{ID: s.id, State: s.state, ExpiresAt: time.Now().UTC().Add(s.grant.TTL())}, nil
}

func (s *fakeSession) Resume(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = WorldActive
	return WorldInfo{ID: s.id, State: s.state, ExpiresAt: time.Now().UTC().Add(s.grant.TTL())}, nil
}

func (s *fakeSession) Checkpoint(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.captureLocked()
	if err != nil {
		return WorldInfo{}, err
	}
	s.state = WorldSnapshotted
	return WorldInfo{
		ID: s.id, State: s.state, StateDigest: st.Digest,
		ExpiresAt: time.Now().UTC().Add(s.grant.TTL()),
	}, nil
}

func (s *fakeSession) Reclaim(ctx context.Context) (WorldInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files = map[string]*fakeFile{}
	s.snapshots = map[string]map[string]*fakeFile{}
	s.state = WorldReclaimed
	return WorldInfo{ID: s.id, State: s.state}, nil
}
