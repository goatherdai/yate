// Package client is the platform-neutral yate host client. It implements a
// Workspace contract matching yaah's substrate.Workspace (via a small adapter
// in yaah for ExecRequest/ExecResult) and adds the explicit lifecycle and
// retained-world calls. It never imports containerd or OS-specific packages.
package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const chunkSize = 64 * 1024

// ExecRequest describes a command to run inside the remote workspace. It
// mirrors yaah's substrate.ExecRequest field-for-field.
type ExecRequest struct {
	Command         string
	Args            []string
	Cwd             string
	Stdin           []byte
	SeparateStreams bool
}

// ExecResult mirrors yaah's substrate.ExecResult.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// Workspace is the client-side file and process contract. yaah's
// substrate.Workspace uses substrate's own ExecRequest/ExecResult structs,
// so yaah adapts this interface in its wiring stage.
type Workspace interface {
	ResolvePath(p string) (string, error)
	ResolveWritePath(p string) (string, error)
	WorkDir() string
	Join(elem ...string) string
	Local() bool
	Shell() (string, string)

	ReadFile(ctx context.Context, p string) ([]byte, error)
	WriteFile(ctx context.Context, p string, data []byte, perm fs.FileMode) error
	Append(ctx context.Context, p string, data []byte, perm fs.FileMode) error
	ReadRange(ctx context.Context, p string, offset, length int64) ([]byte, error)
	Stat(ctx context.Context, p string) (fs.FileInfo, error)
	Lstat(ctx context.Context, p string) (fs.FileInfo, error)
	ReadDir(ctx context.Context, p string) ([]fs.DirEntry, error)
	Remove(ctx context.Context, p string) error
	RemoveAll(ctx context.Context, p string) error
	MkdirAll(ctx context.Context, p string, perm fs.FileMode) error
	Move(ctx context.Context, src, dst string) error
	Copy(ctx context.Context, src, dst string) error
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)
}

var _ Workspace = (*Client)(nil)

type dialConfig struct {
	creds       credentials.TransportCredentials
	dialOptions []grpc.DialOption
}

// DialOption customizes transport security and gRPC dialing.
type DialOption func(*dialConfig)

// WithTransportCredentials sets TLS or mTLS credentials. Phase 2 uses this.
func WithTransportCredentials(creds credentials.TransportCredentials) DialOption {
	return func(c *dialConfig) { c.creds = creds }
}

// WithInsecure uses plaintext gRPC. Intended only for local loopback testing
// or inside an authenticated SSH tunnel.
func WithInsecure() DialOption {
	return func(c *dialConfig) { c.creds = insecure.NewCredentials() }
}

// WithDialOptions appends extra grpc.DialOptions.
func WithDialOptions(opts ...grpc.DialOption) DialOption {
	return func(c *dialConfig) { c.dialOptions = append(c.dialOptions, opts...) }
}

// Client is both a session handle and a Workspace implementation.
type Client struct {
	conn *grpc.ClientConn
	rpc  yateproto.YateClient

	mu        sync.RWMutex
	grant     grant.Grant
	auth      *yateproto.Auth
	macKey    []byte
	workdir   string
	opened    bool
	destroyed bool
}

// Dial connects to a yate endpoint. Defaults to plaintext for local loopback
// unless WithTransportCredentials is supplied.
func Dial(ctx context.Context, target string, opts ...DialOption) (*Client, error) {
	cfg := &dialConfig{creds: insecure.NewCredentials()}
	for _, opt := range opts {
		opt(cfg)
	}
	dialOpts := append([]grpc.DialOption{grpc.WithTransportCredentials(cfg.creds)}, cfg.dialOptions...)
	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("yate dial %q: %w", target, err)
	}
	return &Client{conn: conn, rpc: yateproto.NewYateClient(conn)}, nil
}

// Close closes the underlying gRPC connection.
func (c *Client) Close() error { return c.conn.Close() }

// Version queries the service protocol and method surface.
func (c *Client) Version(ctx context.Context) (*yateproto.VersionResponse, error) {
	v, err := c.rpc.Version(ctx, &yateproto.VersionRequest{})
	return v, mapErr(err)
}

// Probe queries service, image and daemon attestation without a session.
func (c *Client) Probe(ctx context.Context, imageDigest string) (*yateproto.ProbeResponse, error) {
	p, err := c.rpc.Probe(ctx, &yateproto.ProbeRequest{ImageDigest: imageDigest})
	return p, mapErr(err)
}

// Open opens a session bound to grant, enforcing protocol compatibility.
func (c *Client) Open(ctx context.Context, g grant.Grant) error {
	g = g.Normalize()
	if err := g.Validate(); err != nil {
		return err
	}
	wantHash, err := g.Hash()
	if err != nil {
		return err
	}
	resp, err := c.rpc.Open(ctx, &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		return mapErr(err)
	}
	if resp.GrantHash != wantHash {
		return fmt.Errorf("yate server echoed grant hash %q, want %q", resp.GrantHash, wantHash)
	}
	if resp.ProtocolVersion != yateproto.ProtocolVersion {
		_ = c.rpcDestroy(ctx, &yateproto.Auth{SessionId: resp.SessionId, Token: resp.CapabilityToken, GrantHash: resp.GrantHash})
		return fmt.Errorf("protocol mismatch: server %q, client %q", resp.ProtocolVersion, yateproto.ProtocolVersion)
	}
	if len(resp.SessionMacKey) < 32 {
		_ = c.rpcDestroy(ctx, &yateproto.Auth{SessionId: resp.SessionId, Token: resp.CapabilityToken, GrantHash: resp.GrantHash})
		return fmt.Errorf("yate server did not provide a session MAC key for signed sealed artifacts")
	}
	c.mu.Lock()
	c.grant = g
	c.auth = &yateproto.Auth{SessionId: resp.SessionId, Token: resp.CapabilityToken, GrantHash: resp.GrantHash}
	c.macKey = append([]byte(nil), resp.SessionMacKey...)
	c.workdir = g.Root
	c.opened = true
	c.destroyed = false
	c.mu.Unlock()
	return nil
}

func (c *Client) currentAuth() (*yateproto.Auth, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.opened || c.destroyed || c.auth == nil {
		return nil, errors.New("yate session is not open")
	}
	return &yateproto.Auth{
		SessionId: c.auth.SessionId,
		Token:     c.auth.Token,
		GrantHash: c.auth.GrantHash,
	}, nil
}

// Rotate rotates the session capability token. The old token is invalidated
// immediately on the server; subsequent calls use the new token.
func (c *Client) Rotate(ctx context.Context) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	resp, err := c.rpc.Rotate(ctx, &yateproto.RotateRequest{Auth: a})
	if err != nil {
		return mapErr(err)
	}
	c.mu.Lock()
	if c.auth != nil {
		c.auth.Token = resp.CapabilityToken
	}
	c.mu.Unlock()
	return nil
}

// Create provisions the remote workspace container.
func (c *Client) Create(ctx context.Context) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.Create(ctx, &yateproto.CreateRequest{Auth: a})
	return mapErr(err)
}

// Destroy revokes the session capability and destroys the remote container.
func (c *Client) Destroy(ctx context.Context) error {
	c.mu.Lock()
	if c.destroyed || !c.opened {
		c.mu.Unlock()
		return nil
	}
	a := c.auth
	c.destroyed = true
	c.mu.Unlock()
	return c.rpcDestroy(ctx, a)
}

func (c *Client) rpcDestroy(ctx context.Context, a *yateproto.Auth) error {
	_, err := c.rpc.Destroy(ctx, &yateproto.DestroyRequest{Auth: a})
	return mapErr(err)
}

// WorkDir returns the remote workspace root.
func (c *Client) WorkDir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.workdir != "" {
		return c.workdir
	}
	return c.grant.Root
}

// Join joins path elements with POSIX semantics.
func (c *Client) Join(elem ...string) string { return path.Join(elem...) }

// Local is false: files live inside a remote container.
func (c *Client) Local() bool { return false }

// Shell is fixed to (sh, -c).
func (c *Client) Shell() (string, string) { return "sh", "-c" }

// ResolvePath mirrors SandboxWorkspace.ResolvePath: relative paths resolve
// against WorkDir and containment is lexical. The server re-checks every path
// and additionally enforces writable roots and deny patterns.
func (c *Client) ResolvePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("path is required")
	}
	root := strings.TrimSuffix(c.WorkDir(), "/")
	if root == "" {
		root = "/"
	}
	var abs string
	if strings.HasPrefix(p, "/") {
		abs = path.Clean(p)
	} else {
		abs = path.Clean(root + "/" + p)
	}
	if abs == root || root == "/" || strings.HasPrefix(abs, root+"/") {
		return abs, nil
	}
	return "", fmt.Errorf("path %q escapes the workspace root %q", p, root)
}

// ResolveWritePath matches ResolvePath; the host's apply_out guard is the
// accept seam, and the server checks the session grant on every write.
func (c *Client) ResolveWritePath(p string) (string, error) { return c.ResolvePath(p) }

func (c *Client) ReadFile(ctx context.Context, p string) ([]byte, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.ReadFile(ctx, &yateproto.ReadFileRequest{Auth: a, Path: p})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp.Data, nil
}

func (c *Client) WriteFile(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.WriteFile(ctx, &yateproto.WriteFileRequest{
		Auth: a, Path: p, Data: data, Perm: uint32(perm),
	})
	return mapErr(err)
}

func (c *Client) Append(ctx context.Context, p string, data []byte, perm fs.FileMode) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.Append(ctx, &yateproto.AppendRequest{
		Auth: a, Path: p, Data: data, Perm: uint32(perm),
	})
	return mapErr(err)
}

func (c *Client) ReadRange(ctx context.Context, p string, offset, length int64) ([]byte, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.ReadRange(ctx, &yateproto.ReadRangeRequest{
		Auth: a, Path: p, Offset: offset, Length: length,
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp.Data, nil
}

func (c *Client) Stat(ctx context.Context, p string) (fs.FileInfo, error) {
	return c.stat(ctx, p, true)
}

func (c *Client) Lstat(ctx context.Context, p string) (fs.FileInfo, error) {
	return c.stat(ctx, p, false)
}

func (c *Client) stat(ctx context.Context, p string, follow bool) (fs.FileInfo, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	req := &yateproto.StatRequest{Auth: a, Path: p}
	var resp *yateproto.StatResponse
	if follow {
		resp, err = c.rpc.Stat(ctx, req)
	} else {
		resp, err = c.rpc.Lstat(ctx, req)
	}
	if err != nil {
		return nil, mapErr(err)
	}
	return fileInfoFromProto(resp.Info, path.Base(p)), nil
}

func (c *Client) ReadDir(ctx context.Context, p string) ([]fs.DirEntry, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.ReadDir(ctx, &yateproto.ReadDirRequest{Auth: a, Path: p})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]fs.DirEntry, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		fi := fileInfoFromProto(e, e.Name)
		out = append(out, dirEntry{info: fi})
	}
	return out, nil
}

func (c *Client) Remove(ctx context.Context, p string) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.Remove(ctx, &yateproto.RemoveRequest{Auth: a, Path: p})
	return mapErr(err)
}

func (c *Client) RemoveAll(ctx context.Context, p string) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.RemoveAll(ctx, &yateproto.RemoveAllRequest{Auth: a, Path: p})
	return mapErr(err)
}

func (c *Client) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.MkdirAll(ctx, &yateproto.MkdirAllRequest{Auth: a, Path: p, Perm: uint32(perm)})
	return mapErr(err)
}

func (c *Client) Move(ctx context.Context, src, dst string) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.Move(ctx, &yateproto.MoveRequest{Auth: a, Src: src, Dst: dst})
	return mapErr(err)
}

func (c *Client) Copy(ctx context.Context, src, dst string) error {
	a, err := c.currentAuth()
	if err != nil {
		return err
	}
	_, err = c.rpc.Copy(ctx, &yateproto.CopyRequest{Auth: a, Src: src, Dst: dst})
	return mapErr(err)
}

// Exec runs a command through the streaming RPC and returns its combined or
// separated output. Non-zero exit codes return an "exit status N" error with
// ExitCode preserved, matching yaah's SandboxWorkspace contract.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	var stdout, stderr strings.Builder
	var outWriter, errWriter io.Writer = &stdout, &stderr
	if !req.SeparateStreams {
		outWriter, errWriter = &stdout, &stdout
	}
	code, err := c.ExecStream(ctx, req, nil, outWriter, errWriter)
	res := ExecResult{ExitCode: code, Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		return ExecResult{ExitCode: -1}, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("exit status %d", res.ExitCode)
	}
	return res, nil
}

// ExecStream streams stdin from in (or req.Stdin when non-nil) and writes
// stdout/stderr as frames arrive. ctx cancellation cancels the remote command.
func (c *Client) ExecStream(ctx context.Context, req ExecRequest, in io.Reader, stdout, stderr io.Writer) (int, error) {
	a, err := c.currentAuth()
	if err != nil {
		return -1, err
	}
	cwd := req.Cwd
	if cwd == "" {
		cwd = c.WorkDir()
	}
	stream, err := c.rpc.Exec(ctx)
	if err != nil {
		return -1, mapErr(err)
	}
	if err := stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: a}}); err != nil {
		return -1, mapErr(err)
	}
	if err := stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command:         req.Command,
		Args:            append([]string(nil), req.Args...),
		Cwd:             cwd,
		SeparateStreams: req.SeparateStreams || stderr == nil,
		TimeoutNanos:    int64(0),
	}}}); err != nil {
		return -1, mapErr(err)
	}

	stdinSource := in
	if stdinSource == nil && len(req.Stdin) > 0 {
		stdinSource = bytes.NewReader(req.Stdin)
	}
	if stdinSource != nil {
		buf := make([]byte, chunkSize)
		for {
			n, rerr := stdinSource.Read(buf)
			if n > 0 {
				if serr := stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Stdin{
					Stdin: append([]byte(nil), buf[:n]...),
				}}); serr != nil {
					return -1, mapErr(serr)
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				return -1, rerr
			}
		}
	}
	if err := stream.CloseSend(); err != nil {
		return -1, mapErr(err)
	}

	code := -1
	sawTerminal := false
	for {
		frame, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return -1, mapErr(err)
		}
		switch f := frame.Frame.(type) {
		case *yateproto.ExecServerFrame_Stdout:
			if stdout != nil {
				if _, err := stdout.Write(f.Stdout); err != nil {
					return -1, err
				}
			}
		case *yateproto.ExecServerFrame_Stderr:
			w := stderr
			if w == nil {
				w = stdout
			}
			if w != nil {
				if _, err := w.Write(f.Stderr); err != nil {
					return -1, err
				}
			}
		case *yateproto.ExecServerFrame_ExitCode:
			code = int(f.ExitCode)
			sawTerminal = true
		case *yateproto.ExecServerFrame_Error:
			return -1, errors.New(f.Error)
		}
	}
	if !sawTerminal {
		return -1, errors.New("exec stream ended without a terminal exit frame")
	}
	return code, nil
}

// Bootstrap streams a tar archive from r into the remote workspace.
func (c *Client) Bootstrap(ctx context.Context, r io.Reader) (string, error) {
	a, err := c.currentAuth()
	if err != nil {
		return "", err
	}
	stream, err := c.rpc.Bootstrap(ctx)
	if err != nil {
		return "", mapErr(err)
	}
	if err := stream.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Auth{Auth: a}}); err != nil {
		return "", mapErr(err)
	}
	buf := make([]byte, chunkSize)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if serr := stream.Send(&yateproto.BootstrapChunk{Frame: &yateproto.BootstrapChunk_Data{Data: append([]byte(nil), buf[:n]...)}}); serr != nil {
				return "", mapErr(serr)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		return "", mapErr(err)
	}
	return resp.StateDigest, nil
}

// Capture captures the current workspace state into an opaque token.
func (c *Client) Capture(ctx context.Context) (*yateproto.StateToken, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.Capture(ctx, &yateproto.CaptureRequest{Auth: a})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp.State, nil
}

// DiffSinceBaseline returns the diff and sealed delta relative to base.
func (c *Client) DiffSinceBaseline(ctx context.Context, base *yateproto.StateToken, maxLines int32) (*yateproto.DiffResponse, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.DiffSinceBaseline(ctx, &yateproto.DiffRequest{Auth: a, State: base, MaxLines: maxLines})
	if err != nil {
		return nil, mapErr(err)
	}
	if err := c.VerifySealedDelta(resp.Delta); err != nil {
		return nil, err
	}
	return resp, nil
}

// ApplyOut asks the server for a grant-filtered preview. The host's apply_out
// guards and approvals remain the authoritative accept seam.
func (c *Client) ApplyOut(ctx context.Context, delta *yateproto.SealedDelta, dryRun bool, paths []string) (*yateproto.ApplyOutResponse, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.ApplyOut(ctx, &yateproto.ApplyOutRequest{Auth: a, Delta: delta, DryRun: dryRun, Paths: paths})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp, nil
}

// Seal produces a digest-bound sealed delta for a captured state and verifies
// its signature with the session MAC key before returning it to the caller.
func (c *Client) Seal(ctx context.Context, state *yateproto.StateToken) (*yateproto.SealedDelta, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.Seal(ctx, &yateproto.SealRequest{Auth: a, State: state})
	if err != nil {
		return nil, mapErr(err)
	}
	if err := c.VerifySealedDelta(resp.Delta); err != nil {
		return nil, err
	}
	return resp.Delta, nil
}

// VerifySealedDelta verifies a sealed delta's content digest and HMAC
// signature against this session's MAC key. The host apply_out accept seam
// can call this on artifacts received out-of-band as well.
func (c *Client) VerifySealedDelta(delta *yateproto.SealedDelta) error {
	c.mu.RLock()
	key := append([]byte(nil), c.macKey...)
	c.mu.RUnlock()
	if err := yateproto.VerifySealedDelta(key, delta); err != nil {
		return fmt.Errorf("refusing unverified sealed delta: %w", err)
	}
	return nil
}

// Pause pauses the retained remote world.
func (c *Client) Pause(ctx context.Context) (*yateproto.WorldHandle, error) {
	return c.worldOp(ctx, c.rpc.Pause)
}

// Resume resumes a paused retained world.
func (c *Client) Resume(ctx context.Context) (*yateproto.WorldHandle, error) {
	return c.worldOp(ctx, c.rpc.Resume)
}

// Checkpoint snapshots the retained world.
func (c *Client) Checkpoint(ctx context.Context) (*yateproto.WorldHandle, error) {
	return c.worldOp(ctx, c.rpc.Checkpoint)
}

// Reclaim releases retained-world resources.
func (c *Client) Reclaim(ctx context.Context) (*yateproto.WorldHandle, error) {
	return c.worldOp(ctx, c.rpc.Reclaim)
}

func (c *Client) worldOp(ctx context.Context, op func(context.Context, *yateproto.WorldRequest, ...grpc.CallOption) (*yateproto.WorldResponse, error)) (*yateproto.WorldHandle, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := op(ctx, &yateproto.WorldRequest{Auth: a})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp.World, nil
}

// Capabilities returns the typed capability and world-state view.
func (c *Client) Capabilities(ctx context.Context) (*yateproto.CapabilitiesResponse, error) {
	a, err := c.currentAuth()
	if err != nil {
		return nil, err
	}
	resp, err := c.rpc.Capabilities(ctx, &yateproto.CapabilitiesRequest{Auth: a})
	if err != nil {
		return nil, mapErr(err)
	}
	return resp, nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	msg := st.Message()
	switch st.Code() {
	case codes.NotFound:
		return fmt.Errorf("%w: %s", fs.ErrNotExist, msg)
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", fs.ErrPermission, msg)
	case codes.DeadlineExceeded:
		return fmt.Errorf("%w: %s", context.DeadlineExceeded, msg)
	default:
		return err
	}
}

type fileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
	isDir   bool
}

func fileInfoFromProto(p *yateproto.FileInfo, fallbackName string) fs.FileInfo {
	name := p.GetName()
	if name == "" {
		name = fallbackName
	}
	return fileInfo{
		name:    name,
		size:    p.GetSize(),
		mode:    fs.FileMode(p.GetMode()),
		modTime: time.Unix(0, p.GetModTimeNanos()).UTC(),
		isDir:   p.GetIsDir(),
	}
}

func (f fileInfo) Name() string       { return f.name }
func (f fileInfo) Size() int64        { return f.size }
func (f fileInfo) Mode() fs.FileMode  { return f.mode }
func (f fileInfo) ModTime() time.Time { return f.modTime }
func (f fileInfo) IsDir() bool        { return f.isDir }
func (f fileInfo) Sys() any           { return nil }

type dirEntry struct{ info fs.FileInfo }

func (d dirEntry) Name() string               { return d.info.Name() }
func (d dirEntry) IsDir() bool                { return d.info.IsDir() }
func (d dirEntry) Type() fs.FileMode          { return d.info.Mode().Type() }
func (d dirEntry) Info() (fs.FileInfo, error) { return d.info, nil }
