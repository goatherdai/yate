package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxAuthFrames     = 1
	maxBootstrapBytes = 64 << 20
	maxExecChunkBytes = 1 << 20
)

// Service is the gRPC implementation of the closed yate contract. It is
// platform-neutral; authentication and path checks are layered here so the
// fake and the real croft driver share identical enforcement semantics.
type Service struct {
	yateproto.UnimplementedYateServer

	driver      Driver
	mu          sync.Mutex
	sessions    map[string]*activeSession
	now         func() time.Time
	maxSessions int
}

type activeSession struct {
	id         string
	token      string
	grantHash  string
	grant      grant.Grant
	session    Session
	expiresAt  time.Time
	worldState WorldState
}

// NewService wires a Driver into the service with safe defaults.
func NewService(d Driver) *Service {
	return &Service{
		driver:      d,
		sessions:    map[string]*activeSession{},
		now:         time.Now,
		maxSessions: 64,
	}
}

// SetClock replaces the clock used for TTL checks (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SetMaxSessions bounds concurrent sessions (Phase 5 sweeper will also use it).
func (s *Service) SetMaxSessions(n int) { s.maxSessions = n }

func (s *Service) Version(context.Context, *yateproto.VersionRequest) (*yateproto.VersionResponse, error) {
	return &yateproto.VersionResponse{
		ProtocolVersion: yateproto.ProtocolVersion,
		ServiceVersion:  yateproto.ServiceVersion,
		Methods:         yateproto.FullMethodNames(),
	}, nil
}

func (s *Service) Probe(ctx context.Context, req *yateproto.ProbeRequest) (*yateproto.ProbeResponse, error) {
	info, err := s.driver.Probe(ctx, req.GetImageDigest())
	if err != nil {
		return nil, toStatus(err, codes.FailedPrecondition)
	}
	if info.EnforcementEvidence != yateproto.EnforcementEvidence {
		return nil, status.Error(codes.Internal, "driver reported invalid enforcement evidence")
	}
	return &yateproto.ProbeResponse{
		ServiceVersion:      info.ServiceVersion,
		ProtocolVersion:     yateproto.ProtocolVersion,
		ImageDigest:         info.ImageDigest,
		DaemonVersion:       info.DaemonVersion,
		EnforcementEvidence: info.EnforcementEvidence,
		Capabilities:        info.Capabilities,
	}, nil
}

func (s *Service) Open(ctx context.Context, req *yateproto.OpenRequest) (*yateproto.OpenResponse, error) {
	g, err := yateproto.GrantFromProto(req.GetGrant())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid grant: %v", err))
	}
	hash, err := g.Hash()
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid grant: %v", err))
	}
	sessionID, err := randomHex(16)
	if err != nil {
		return nil, status.Error(codes.Internal, "generate session id")
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, status.Error(codes.Internal, "generate capability token")
	}

	s.mu.Lock()
	if len(s.sessions) >= s.maxSessions {
		s.mu.Unlock()
		return nil, status.Error(codes.ResourceExhausted, "session cap reached")
	}
	s.mu.Unlock()

	session, err := s.driver.Open(ctx, sessionID, g)
	if err != nil {
		return nil, toStatus(err, codes.FailedPrecondition)
	}
	expiresAt := s.now().Add(g.TTL())
	entry := &activeSession{
		id:         sessionID,
		token:      token,
		grantHash:  hash,
		grant:      g,
		session:    session,
		expiresAt:  expiresAt,
		worldState: WorldActive,
	}
	s.mu.Lock()
	s.sessions[sessionID] = entry
	s.mu.Unlock()

	return &yateproto.OpenResponse{
		SessionId:       sessionID,
		CapabilityToken: token,
		GrantHash:       hash,
		ProtocolVersion: yateproto.ProtocolVersion,
		ImageDigest:     g.ImageDigest,
		ExpiresAtUnix:   expiresAt.Unix(),
		World: worldInfoToProto(WorldInfo{
			ID:        sessionID,
			State:     WorldActive,
			ExpiresAt: expiresAt,
		}),
	}, nil
}

func (s *Service) authenticate(a *yateproto.Auth) (*activeSession, error) {
	if err := a.RequireAuth(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[a.SessionId]
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "unknown or revoked session")
	}
	if subtle.ConstantTimeCompare([]byte(entry.token), []byte(a.Token)) != 1 {
		return nil, status.Error(codes.Unauthenticated, "invalid capability token")
	}
	if subtle.ConstantTimeCompare([]byte(entry.grantHash), []byte(a.GrantHash)) != 1 {
		return nil, status.Error(codes.PermissionDenied, "grant hash mismatch")
	}
	if !s.now().Before(entry.expiresAt) {
		delete(s.sessions, a.SessionId)
		return nil, status.Error(codes.Unauthenticated, "session expired")
	}
	return entry, nil
}

func (s *Service) revoke(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
}

// guardRead enforces containment on a read path. It is lexical; phase 2 adds
// symlink-safe resolution inside the real driver's guard.
func (s *Service) guardRead(e *activeSession, p string) (string, error) {
	clean, err := cleanWorkspacePath(e.grant.Root, p)
	if err != nil {
		if strings.Contains(err.Error(), "outside grant root") || strings.Contains(err.Error(), ". or ..") {
			return "", status.Error(codes.PermissionDenied, err.Error())
		}
		return "", status.Error(codes.InvalidArgument, err.Error())
	}
	if clean != e.grant.Root && !underRoot(e.grant.Root, clean) {
		return "", status.Error(codes.PermissionDenied, "path outside grant root")
	}
	return clean, nil
}

// guardWrite enforces writable roots and deny patterns in addition to the root.
func (s *Service) guardWrite(e *activeSession, p string) (string, error) {
	clean, err := s.guardRead(e, p)
	if err != nil {
		return "", err
	}
	if !e.grant.WriteAllowed(clean) {
		return "", status.Error(codes.PermissionDenied, "path outside grant writable roots or denied")
	}
	return clean, nil
}

func cleanWorkspacePath(root, p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\\") || !strings.HasPrefix(p, "/") {
		return "", errors.New("path must be a clean absolute POSIX path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return "", errors.New("path contains . or .. segments")
		}
	}
	clean := strings.TrimSuffix(p, "/")
	if clean == "" {
		clean = "/"
	}
	if clean != root && !underRoot(root, clean) {
		return "", errors.New("path outside grant root")
	}
	return clean, nil
}

func underRoot(root, p string) bool {
	if root == "/" {
		return strings.HasPrefix(p, "/") && p != "/"
	}
	return strings.HasPrefix(p, root+"/")
}

func (s *Service) Create(ctx context.Context, req *yateproto.CreateRequest) (*yateproto.CreateResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	if err := e.session.Create(ctx); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.CreateResponse{Workdir: e.grant.Root}, nil
}

func (s *Service) Destroy(ctx context.Context, req *yateproto.DestroyRequest) (*yateproto.DestroyResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	s.revoke(e.id)
	if err := e.session.Destroy(ctx); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.DestroyResponse{}, nil
}

func (s *Service) ReadFile(ctx context.Context, req *yateproto.ReadFileRequest) (*yateproto.ReadFileResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardRead(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	data, err := e.session.ReadFile(ctx, p)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	if err := checkDataCap(e, int64(len(data))); err != nil {
		return nil, err
	}
	return &yateproto.ReadFileResponse{Data: data}, nil
}

func (s *Service) WriteFile(ctx context.Context, req *yateproto.WriteFileRequest) (*yateproto.WriteFileResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardWrite(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := checkDataCap(e, int64(len(req.Data))); err != nil {
		return nil, err
	}
	if err := e.session.WriteFile(ctx, p, req.Data, fs.FileMode(req.Perm)); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.WriteFileResponse{}, nil
}

func (s *Service) Append(ctx context.Context, req *yateproto.AppendRequest) (*yateproto.AppendResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardWrite(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := checkDataCap(e, int64(len(req.Data))); err != nil {
		return nil, err
	}
	if err := e.session.Append(ctx, p, req.Data, fs.FileMode(req.Perm)); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.AppendResponse{}, nil
}

func (s *Service) ReadRange(ctx context.Context, req *yateproto.ReadRangeRequest) (*yateproto.ReadRangeResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardRead(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if req.Offset < 0 || req.Length < 0 {
		return nil, status.Error(codes.InvalidArgument, "negative offset or length")
	}
	if err := checkDataCap(e, req.Length); err != nil {
		return nil, err
	}
	data, err := e.session.ReadRange(ctx, p, req.Offset, req.Length)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.ReadRangeResponse{Data: data}, nil
}

func (s *Service) Stat(ctx context.Context, req *yateproto.StatRequest) (*yateproto.StatResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardRead(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	fi, err := e.session.Stat(ctx, p, true)
	if err != nil {
		return nil, toStatus(err, codes.NotFound)
	}
	return &yateproto.StatResponse{Info: fileInfoToProto(fi)}, nil
}

func (s *Service) Lstat(ctx context.Context, req *yateproto.StatRequest) (*yateproto.StatResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardRead(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	fi, err := e.session.Stat(ctx, p, false)
	if err != nil {
		return nil, toStatus(err, codes.NotFound)
	}
	return &yateproto.StatResponse{Info: fileInfoToProto(fi)}, nil
}

func (s *Service) ReadDir(ctx context.Context, req *yateproto.ReadDirRequest) (*yateproto.ReadDirResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardRead(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	entries, err := e.session.ReadDir(ctx, p)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	out := &yateproto.ReadDirResponse{Entries: make([]*yateproto.FileInfo, 0, len(entries))}
	for _, fi := range entries {
		out.Entries = append(out.Entries, fileInfoToProto(fi))
	}
	return out, nil
}

func (s *Service) Remove(ctx context.Context, req *yateproto.RemoveRequest) (*yateproto.RemoveResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardWrite(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := e.session.Remove(ctx, p); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.RemoveResponse{}, nil
}

func (s *Service) RemoveAll(ctx context.Context, req *yateproto.RemoveAllRequest) (*yateproto.RemoveAllResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardWrite(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if p == e.grant.Root {
		return nil, status.Error(codes.PermissionDenied, "refusing to remove workspace root")
	}
	if err := e.session.RemoveAll(ctx, p); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.RemoveAllResponse{}, nil
}

func (s *Service) MkdirAll(ctx context.Context, req *yateproto.MkdirAllRequest) (*yateproto.MkdirAllResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	p, err := s.guardWrite(e, req.GetPath())
	if err != nil {
		return nil, err
	}
	if err := e.session.MkdirAll(ctx, p, fs.FileMode(req.Perm)); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.MkdirAllResponse{}, nil
}

func (s *Service) Move(ctx context.Context, req *yateproto.MoveRequest) (*yateproto.MoveResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	src, err := s.guardWrite(e, req.GetSrc())
	if err != nil {
		return nil, err
	}
	dst, err := s.guardWrite(e, req.GetDst())
	if err != nil {
		return nil, err
	}
	if err := e.session.Move(ctx, src, dst); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.MoveResponse{}, nil
}

func (s *Service) Copy(ctx context.Context, req *yateproto.CopyRequest) (*yateproto.CopyResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	src, err := s.guardRead(e, req.GetSrc())
	if err != nil {
		return nil, err
	}
	dst, err := s.guardWrite(e, req.GetDst())
	if err != nil {
		return nil, err
	}
	if err := checkDataCap(e, e.grant.Limits.MaxFileBytes); err != nil {
		return nil, err
	}
	if err := e.session.Copy(ctx, src, dst); err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.CopyResponse{}, nil
}

func checkDataCap(e *activeSession, n int64) error {
	if cap := e.grant.Limits.MaxFileBytes; cap > 0 && n > cap {
		return status.Errorf(codes.ResourceExhausted, "data exceeds grant max_file_bytes %d", cap)
	}
	return nil
}

func (s *Service) Capture(ctx context.Context, req *yateproto.CaptureRequest) (*yateproto.CaptureResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	st, err := e.session.Capture(ctx)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.CaptureResponse{State: stateTokenToProto(st)}, nil
}

func (s *Service) DiffSinceBaseline(ctx context.Context, req *yateproto.DiffRequest) (*yateproto.DiffResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	res, err := e.session.DiffSinceBaseline(ctx, stateTokenFromProto(req.GetState()), int(req.GetMaxLines()))
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.DiffResponse{
		Diff:  res.Diff,
		Files: res.Files,
		Delta: deltaToProto(res.Delta),
	}, nil
}

func (s *Service) ApplyOut(ctx context.Context, req *yateproto.ApplyOutRequest) (*yateproto.ApplyOutResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	delta := deltaFromProto(req.GetDelta())
	res, err := e.session.ApplyOut(ctx, delta, req.GetDryRun(), req.GetPaths())
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.ApplyOutResponse{Allowed: res.Allowed, Denied: res.Denied}, nil
}

func (s *Service) Seal(ctx context.Context, req *yateproto.SealRequest) (*yateproto.SealResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	delta, err := e.session.Seal(ctx, stateTokenFromProto(req.GetState()))
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	return &yateproto.SealResponse{Delta: deltaToProto(delta)}, nil
}

func deltaFromProto(p *yateproto.SealedDelta) SealedDelta {
	if p == nil {
		return SealedDelta{}
	}
	d := SealedDelta{
		Base:            stateTokenFromProto(p.GetBase()),
		Post:            stateTokenFromProto(p.GetPost()),
		Digest:          p.GetDigest(),
		Signature:       p.GetSignature(),
		BaseImageDigest: p.GetBaseImageDigest(),
		PostImageDigest: p.GetPostImageDigest(),
		Entries:         make([]DeltaEntry, 0, len(p.GetEntries())),
	}
	for _, e := range p.GetEntries() {
		op := DeltaWrite
		if e.GetOp() == yateproto.DeltaEntry_OP_DELETE {
			op = DeltaDelete
		}
		d.Entries = append(d.Entries, DeltaEntry{
			Op:   op,
			Path: e.GetPath(),
			Data: e.GetData(),
			Mode: fs.FileMode(e.GetMode()),
		})
	}
	return d
}

func (s *Service) Pause(ctx context.Context, req *yateproto.WorldRequest) (*yateproto.WorldResponse, error) {
	return s.worldOp(ctx, req, Session.Pause)
}

func (s *Service) Resume(ctx context.Context, req *yateproto.WorldRequest) (*yateproto.WorldResponse, error) {
	return s.worldOp(ctx, req, Session.Resume)
}

func (s *Service) Checkpoint(ctx context.Context, req *yateproto.WorldRequest) (*yateproto.WorldResponse, error) {
	return s.worldOp(ctx, req, Session.Checkpoint)
}

func (s *Service) Reclaim(ctx context.Context, req *yateproto.WorldRequest) (*yateproto.WorldResponse, error) {
	return s.worldOp(ctx, req, Session.Reclaim)
}

func (s *Service) worldOp(
	ctx context.Context,
	req *yateproto.WorldRequest,
	op func(Session, context.Context) (WorldInfo, error),
) (*yateproto.WorldResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	if req.GetWorldId() != "" && req.GetWorldId() != e.id {
		return nil, status.Error(codes.PermissionDenied, "world handle does not belong to session")
	}
	info, err := op(e.session, ctx)
	if err != nil {
		return nil, toStatus(err, codes.FailedPrecondition)
	}
	e.worldState = info.State
	return &yateproto.WorldResponse{World: worldInfoToProto(info)}, nil
}

func (s *Service) Capabilities(ctx context.Context, req *yateproto.CapabilitiesRequest) (*yateproto.CapabilitiesResponse, error) {
	e, err := s.authenticate(req.GetAuth())
	if err != nil {
		return nil, err
	}
	info, err := s.driver.Capabilities(ctx)
	if err != nil {
		return nil, toStatus(err, codes.Internal)
	}
	if info.EnforcementEvidence != yateproto.EnforcementEvidence {
		return nil, status.Error(codes.Internal, "driver reported invalid enforcement evidence")
	}
	state := e.worldState
	if state == "" {
		state = WorldActive
	}
	return &yateproto.CapabilitiesResponse{
		EnforcementEvidence: info.EnforcementEvidence,
		WorldState:          string(state),
		Capabilities:        info.Capabilities,
		ServiceVersion:      yateproto.ServiceVersion,
		ProtocolVersion:     yateproto.ProtocolVersion,
	}, nil
}

func (s *Service) Exec(stream yateproto.Yate_ExecServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	e, err := s.authenticate(first.GetAuth())
	if err != nil {
		return err
	}
	second, err := stream.Recv()
	if err != nil {
		return err
	}
	start := second.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "second Exec frame must carry ExecSpec")
	}
	if start.Command != "sh" || len(start.Args) == 0 || start.Args[0] != "-c" {
		return status.Error(codes.InvalidArgument, "shell is fixed to (sh, -c)")
	}
	cwd := start.Cwd
	if cwd == "" {
		cwd = e.grant.Root
	}
	if _, err := s.guardRead(e, cwd); err != nil {
		return err
	}
	timeout := time.Duration(start.TimeoutNanos)
	if timeout <= 0 || (e.grant.Limits.MaxExecSeconds > 0 && timeout > time.Duration(e.grant.Limits.MaxExecSeconds)*time.Second) {
		timeout = time.Duration(e.grant.Limits.MaxExecSeconds) * time.Second
	}
	ctx := stream.Context()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	spec := ExecSpec{
		Command:         start.Command,
		Args:            append([]string(nil), start.Args...),
		Cwd:             cwd,
		SeparateStreams: start.SeparateStreams,
		Timeout:         timeout,
	}
	stdin := make(chan []byte, 8)
	out := make(chan ExecFrame, 16)
	recvErr := make(chan error, 1)
	go func() {
		defer close(stdin)
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				recvErr <- nil
				return
			}
			if err != nil {
				recvErr <- err
				return
			}
			chunk := f.GetStdin()
			if len(chunk) == 0 {
				continue
			}
			if len(chunk) > maxExecChunkBytes {
				recvErr <- status.Error(codes.ResourceExhausted, "stdin chunk exceeds cap")
				return
			}
			select {
			case stdin <- chunk:
			case <-ctx.Done():
				recvErr <- ctx.Err()
				return
			}
		}
	}()

	exitCode := -1
	execErr := make(chan error, 1)
	go func() {
		code, err := e.session.Exec(ctx, spec, stdin, out)
		exitCode = code
		close(out)
		execErr <- err
	}()

	capBytes := e.grant.Limits.MaxOutputBytes
	var sentBytes int64
	var sendErr error
loop:
	for frame := range out {
		n := int64(len(frame.Stdout) + len(frame.Stderr))
		if capBytes > 0 && sentBytes+n > capBytes {
			if cancel != nil {
				cancel()
			}
			sendErr = status.Errorf(codes.ResourceExhausted, "exec output exceeds grant max_output_bytes %d", capBytes)
			break loop
		}
		sentBytes += n
		if len(frame.Stdout) > 0 {
			if err := stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Stdout{Stdout: frame.Stdout}}); err != nil {
				sendErr = err
				break loop
			}
		}
		if len(frame.Stderr) > 0 {
			if err := stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Stderr{Stderr: frame.Stderr}}); err != nil {
				sendErr = err
				break loop
			}
		}
	}
	runErr := <-execErr
	if cancel != nil {
		cancel()
	}
	<-recvErr
	if sendErr != nil {
		return sendErr
	}
	if runErr != nil {
		_ = stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Error{Error: runErr.Error()}})
		return nil
	}
	return stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_ExitCode{ExitCode: int32(exitCode)}})
}

func (s *Service) Bootstrap(stream yateproto.Yate_BootstrapServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	e, err := s.authenticate(first.GetAuth())
	if err != nil {
		return err
	}
	capBytes := e.grant.Limits.MaxFileBytes
	if capBytes <= 0 || capBytes > maxBootstrapBytes {
		capBytes = maxBootstrapBytes
	}
	pr, pw := io.Pipe()
	copyErr := make(chan error, 1)
	go func() {
		defer pw.Close()
		var total int64
		write := func(data []byte) error {
			total += int64(len(data))
			if total > capBytes {
				return status.Errorf(codes.ResourceExhausted, "bootstrap exceeds %d bytes", capBytes)
			}
			_, err := pw.Write(data)
			return err
		}
		if err := write(first.GetData()); err != nil {
			copyErr <- err
			return
		}
		for {
			chunk, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				copyErr <- nil
				return
			}
			if err != nil {
				copyErr <- err
				return
			}
			if err := write(chunk.GetData()); err != nil {
				copyErr <- err
				return
			}
		}
	}()
	digest, err := e.session.Bootstrap(stream.Context(), pr)
	// Ensure the pipe writer observes the reader finishing before inspecting copyErr.
	_, _ = io.Copy(io.Discard, pr)
	cErr := <-copyErr
	if cErr != nil {
		return cErr
	}
	if err != nil {
		return toStatus(err, codes.Internal)
	}
	return stream.SendAndClose(&yateproto.BootstrapResponse{StateDigest: digest})
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func toStatus(err error, fallback codes.Code) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(fallback, err.Error())
}
