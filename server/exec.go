package server

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Stream size and chunk caps. These are independent of the container image's
// own limits so a malicious or buggy guest cannot stream unbounded bytes.
const (
	maxExecChunkBytes     = 1 << 20
	maxExecTotalWireBytes = 256 << 20 // absolute ceiling when grant sets no output cap
)

// vmFIFO is a named pipe created inside the VM's private local directory. It
// is never on a host-mounted filesystem and is removed when exec finishes.
type vmFIFO struct {
	path string
	f    *os.File
}

// execStreamRunner owns streaming Exec handling, FIFO lifecycle and stream
// size enforcement. It is shared by the fake and croft drivers.
type execStreamRunner struct {
	svc *Service
}

func (r *execStreamRunner) run(stream yateproto.Yate_ExecServer) error {
	s := r.svc
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	e, err := s.authenticate(stream.Context(), first.GetAuth())
	if err != nil {
		s.auditEvent(stream.Context(), "Exec", nil, "", "", -1, "denied", status.Convert(err).Message())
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
		err := status.Error(codes.InvalidArgument, "shell is fixed to (sh, -c)")
		s.auditEvent(stream.Context(), "Exec", e, "", "", -1, "denied", "non-shell exec")
		return err
	}
	cwd := start.Cwd
	if cwd == "" {
		cwd = e.grant.Root
	}
	if _, err := s.guardRead(e, cwd); err != nil {
		s.auditEvent(stream.Context(), "Exec", e, CommandDigest(start.Command, start.Args, cwd), "", -1, "denied", "cwd outside root")
		return err
	}

	timeout := time.Duration(start.TimeoutNanos)
	maxExec := time.Duration(e.grant.Limits.MaxExecSeconds) * time.Second
	if timeout <= 0 || (maxExec > 0 && timeout > maxExec) {
		timeout = maxExec
	}
	ctx := stream.Context()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	execRegID := s.execs.add(e.id, cancel)
	defer func() {
		s.execs.remove(e.id, execRegID)
		cancel()
	}()
	spec := ExecSpec{
		Command:         start.Command,
		Args:            append([]string(nil), start.Args...),
		Cwd:             cwd,
		SeparateStreams: start.SeparateStreams,
		Timeout:         timeout,
	}
	cmdHash := CommandDigest(start.Command, start.Args, cwd)

	stdin := make(chan []byte, 8)
	out := make(chan ExecFrame, 16)
	recvErr := make(chan error, 1)
	go func() {
		defer close(stdin)
		for {
			// Respect cancellation promptly between receives as well.
			select {
			case <-ctx.Done():
				recvErr <- ctx.Err()
				return
			default:
			}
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

	// If the stdin receiver fails (e.g. chunk exceeds cap), abort the exec.
	go func() {
		select {
		case rerr := <-recvErr:
			if rerr != nil {
				cancel()
			}
		case <-ctx.Done():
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
	absCap := capBytes
	if absCap <= 0 || absCap > maxExecTotalWireBytes {
		absCap = maxExecTotalWireBytes
	}
	var sentBytes int64
	var sendErr error
	for frame := range out {
		n := int64(len(frame.Stdout) + len(frame.Stderr))
		if capBytes > 0 && sentBytes+n > capBytes {
			cancel()
			sendErr = status.Errorf(codes.ResourceExhausted, "exec output exceeds grant max_output_bytes %d", capBytes)
			break
		}
		if sentBytes+n > absCap {
			cancel()
			sendErr = status.Errorf(codes.ResourceExhausted, "exec output exceeds absolute stream ceiling")
			break
		}
		sentBytes += n
		if len(frame.Stdout) > 0 {
			if err := stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Stdout{Stdout: frame.Stdout}}); err != nil {
				sendErr = err
				break
			}
		}
		if len(frame.Stderr) > 0 {
			if err := stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Stderr{Stderr: frame.Stderr}}); err != nil {
				sendErr = err
				break
			}
		}
	}
	runErr := <-execErr
	cancel()

	// Do NOT block on recvErr here: the client may legitimately keep its stdin
	// stream open. Once we return from the RPC handler, gRPC closes the server
	// stream, which unblocks the receive goroutine above.

	if sendErr != nil {
		s.auditEvent(stream.Context(), "Exec", e, cmdHash, "", exitCode, "denied", "stream cap or send error")
		return sendErr
	}
	if runErr != nil {
		s.auditEvent(stream.Context(), "Exec", e, cmdHash, "", exitCode, "error", runErr.Error())
		_ = stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_Error{Error: runErr.Error()}})
		return nil
	}
	s.auditEvent(stream.Context(), "Exec", e, cmdHash, "", exitCode, "ok", "")
	return stream.Send(&yateproto.ExecServerFrame{Frame: &yateproto.ExecServerFrame_ExitCode{ExitCode: int32(exitCode)}})
}

// NewVMFIFO creates a named pipe inside a verified VM-local directory. It is
// exported for the Linux croft session's FIFO handling and tests.
func NewVMFIFO(baseDir, name string) (*vmFIFO, error) {
	dir, err := NewVMLocalDir(baseDir, "yate-fifo-")
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, name)
	if err := mkfifoVM(p); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &vmFIFO{path: p, f: f}, nil
}

// Path returns the FIFO path inside the VM filesystem.
func (v *vmFIFO) Path() string { return v.path }

// Close removes both the open handle and the FIFO file from the VM filesystem.
func (v *vmFIFO) Close() error {
	err := v.f.Close()
	_ = os.Remove(v.path)
	_ = os.Remove(filepath.Dir(v.path))
	return err
}
