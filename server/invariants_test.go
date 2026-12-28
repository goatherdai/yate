package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func dialInsecure(t *testing.T, addr string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func startServiceOnTCP(t *testing.T, svc *server.Service) (*server.Service, yateproto.YateClient, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := server.NewGRPCServer(svc)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop(); _ = lis.Close() })
	conn := dialInsecure(t, lis.Addr().String())
	return svc, yateproto.NewYateClient(conn), lis.Addr().String()
}

func TestInvariantGrantImmutableAndUnwidenable(t *testing.T) {
	_, cli, _ := startServiceOnTCP(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	parent := validGrant()

	widened := parent
	widened.WritableRoots = append(append([]string(nil), parent.WritableRoots...), "/etc")
	if _, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(widened)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Open accepted writable root outside root: %v", err)
	}
	widerEgress := parent
	widerEgress.Egress = grant.EgressAllowAll
	r1, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(parent)})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(widerEgress)})
	if err != nil {
		t.Fatal(err)
	}
	if r1.GrantHash == r2.GrantHash {
		t.Fatal("wider grant produced identical hash")
	}
	// Session 1's token with session 2's ID (or vice versa) fails.
	mixed := &yateproto.Auth{SessionId: r2.SessionId, Token: r1.CapabilityToken, GrantHash: r1.GrantHash}
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: mixed, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cross-session token mix accepted: %v", err)
	}
}

func TestInvariantApplyOutPreviewRefusesHarnessPathsInSealedDelta(t *testing.T) {
	cli := startService(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	auth, _ := openSession(t, cli, validGrant())
	resp, err := cli.ApplyOut(t.Context(), &yateproto.ApplyOutRequest{
		Auth: auth,
		Delta: &yateproto.SealedDelta{Entries: []*yateproto.DeltaEntry{
			{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/workspace/src/ok.txt", Data: []byte("ok")},
			{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/workspace/.yaah/config.yaml", Data: []byte("bad")},
			{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/workspace/.agents/role.md", Data: []byte("bad")},
			{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/workspace/docs/notes.md", Data: []byte("outside writable")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Denied) != 3 || len(resp.Allowed) != 1 {
		t.Fatalf("apply_out preview failed to filter: allowed=%v denied=%v", resp.Allowed, resp.Denied)
	}
}

func TestInvariantTokenRotationInvalidatesOldToken(t *testing.T) {
	_, cli, addr := startServiceOnTCP(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	raw := yateproto.NewYateClient(dialInsecure(t, addr))
	_ = cli

	ro, err := raw.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(validGrant())})
	if err != nil {
		t.Fatal(err)
	}
	oldAuth := &yateproto.Auth{SessionId: ro.SessionId, Token: ro.CapabilityToken, GrantHash: ro.GrantHash}
	rot, err := raw.Rotate(t.Context(), &yateproto.RotateRequest{Auth: oldAuth})
	if err != nil {
		t.Fatal(err)
	}
	if rot.CapabilityToken == ro.CapabilityToken || len(rot.CapabilityToken) < 40 {
		t.Fatalf("rotation did not issue a fresh 256-bit token: %q", rot.CapabilityToken)
	}
	if _, err := raw.ReadFile(t.Context(), &yateproto.ReadFileRequest{Auth: oldAuth, Path: "/workspace/src/a"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("old token after Rotate: %v, want Unauthenticated", err)
	}
	newAuth := &yateproto.Auth{SessionId: ro.SessionId, Token: rot.CapabilityToken, GrantHash: ro.GrantHash}
	if _, err := raw.Stat(t.Context(), &yateproto.StatRequest{Auth: newAuth, Path: "/workspace"}); err != nil {
		t.Fatalf("new token after Rotate failed: %v", err)
	}
}

func TestInvariantRevocationKillsInFlightExecStream(t *testing.T) {
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	cli := startService(t, svc)
	auth, _ := openSession(t, cli, validGrant())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := cli.Exec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}})
	_ = stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "sh", Args: []string{"-c", "sleep 30"},
	}}})

	time.Sleep(50 * time.Millisecond)
	if _, err := cli.Destroy(ctx, &yateproto.DestroyRequest{Auth: auth}); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{}, 1)
	go func() {
		for {
			_, err := stream.Recv()
			if err != nil {
				done <- struct{}{}
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("exec stream survived revocation")
	}
	if _, err := cli.Stat(ctx, &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked token still accepted: %v", err)
	}
}

func TestInvariantTTLExpiryRevokes(t *testing.T) {
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	base := time.Now()
	svc.SetClock(func() time.Time { return base })
	cli := startService(t, svc)
	auth, _ := openSession(t, cli, validGrant())
	base = base.Add(11 * time.Minute)
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired session accepted: %v", err)
	}
}

func TestStreamAndFileSizeCaps(t *testing.T) {
	_, cli, _ := startServiceOnTCP(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	g := validGrant()
	g.Limits.MaxOutputBytes = 128
	g.Limits.MaxFileBytes = 100
	r, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		t.Fatal(err)
	}
	auth := &yateproto.Auth{SessionId: r.SessionId, Token: r.CapabilityToken, GrantHash: r.GrantHash}

	// WriteFile cap.
	if _, err := cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{
		Auth: auth, Path: "/workspace/src/big", Data: bytes.Repeat([]byte("a"), 101),
	}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized WriteFile: %v, want ResourceExhausted", err)
	}

	// Append beyond MaxFileBytes is also refused.
	if _, err := cli.Append(t.Context(), &yateproto.AppendRequest{
		Auth: auth, Path: "/workspace/src/big", Data: bytes.Repeat([]byte("b"), 101), Perm: 0o644,
	}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized Append: %v, want ResourceExhausted", err)
	}
}

func TestExecOutputStreamCap(t *testing.T) {
	_, cli, addr := startServiceOnTCP(t, server.NewService(server.NewFakeDriver(testImageDigest)))
	_ = cli
	g := validGrant()
	g.Limits.MaxOutputBytes = 64
	raw := yateproto.NewYateClient(dialInsecure(t, addr))
	r, err := raw.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		t.Fatal(err)
	}
	auth := &yateproto.Auth{SessionId: r.SessionId, Token: r.CapabilityToken, GrantHash: r.GrantHash}
	// Use fake default branch: echoes "fake exec: <script>" — make script 200 bytes.
	longScript := strings.Repeat("x", 200)
	st, err := raw.Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}})
	_ = st.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "sh", Args: []string{"-c", longScript},
	}}})
	_ = st.CloseSend()
	gotCapErr := false
	for {
		_, err := st.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			if status.Code(err) == codes.ResourceExhausted {
				gotCapErr = true
			}
			break
		}
	}
	if !gotCapErr {
		t.Fatal("exec exceeding max_output_bytes did not fail with ResourceExhausted")
	}
}

func TestAuditLoggerRecordsEffectsAndOmitsTokens(t *testing.T) {
	mem := &server.MemoryAuditLogger{}
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	svc.SetAuditLogger(mem)
	cli := startService(t, svc)

	g := validGrant()
	resp, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		t.Fatal(err)
	}
	auth := &yateproto.Auth{SessionId: resp.SessionId, Token: resp.CapabilityToken, GrantHash: resp.GrantHash}
	// Denied write.
	_, _ = cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{Auth: auth, Path: "/workspace/etc/passwd", Data: []byte("x")})
	// Allowed write.
	_, _ = cli.WriteFile(t.Context(), &yateproto.WriteFileRequest{Auth: auth, Path: "/workspace/src/a.txt", Data: []byte("hello"), Perm: 0o644})
	// Exec.
	stream, _ := cli.Exec(t.Context())
	_ = stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Auth{Auth: auth}})
	_ = stream.Send(&yateproto.ExecClientFrame{Frame: &yateproto.ExecClientFrame_Start{Start: &yateproto.ExecSpec{
		Command: "sh", Args: []string{"-c", "echo audit"},
	}}})
	_ = stream.CloseSend()
	for {
		_, err := stream.Recv()
		if err != nil {
			break
		}
	}
	_, _ = cli.Rotate(t.Context(), &yateproto.RotateRequest{Auth: auth})
	events := mem.Events()

	var sawOpen, sawDeniedWrite, sawExec bool
	var wantExecHash string
	wantExecHash = server.CommandDigest("sh", []string{"-c", "echo audit"}, "/workspace")
	for _, ev := range events {
		switch ev.Method {
		case "Open":
			sawOpen = true
			if ev.GrantHash != resp.GrantHash || ev.ImageDigest != testImageDigest {
				t.Errorf("Open audit missing grant/image digests: %+v", ev)
			}
		case "WriteFile":
			if ev.Outcome == "denied" {
				sawDeniedWrite = true
			}
		case "Exec":
			sawExec = true
			if ev.CommandHash != wantExecHash {
				t.Errorf("Exec command hash = %q, want %q", ev.CommandHash, wantExecHash)
			}
		}
	}
	if !sawOpen || !sawDeniedWrite || !sawExec {
		t.Fatalf("missing expected audit events: open=%v deniedWrite=%v exec=%v", sawOpen, sawDeniedWrite, sawExec)
	}
	// Serialize all events and assert no token material appears.
	rawJSON, _ := json.Marshal(events)
	if strings.Contains(string(rawJSON), resp.CapabilityToken) {
		t.Fatal("capability token leaked into audit log")
	}

	// FileAuditLogger: append-only, 0600, refuses host mounts.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	al, err := server.NewFileAuditLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	al.Record(server.AuditEvent{Method: "test1"})
	al2, err := server.NewFileAuditLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	al2.Record(server.AuditEvent{Method: "test2"})
	_ = al.Close()
	_ = al2.Close()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "test1") || !strings.Contains(lines[1], "test2") {
		t.Fatalf("audit file did not append: %q", string(b))
	}
	info, _ := os.Stat(logPath)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestVMFIFOLifecycleAndHostInvisibility(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("VM-local named-pipe FIFOs are a Unix server feature")
	}
	v, err := server.NewVMFIFO("", "test.fifo")
	if err != nil {
		t.Fatal(err)
	}
	p := v.Path()
	if strings.HasPrefix(p, "/Users/") || strings.HasPrefix(p, "/mnt/") {
		t.Fatalf("FIFO created on host mount: %s", p)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("expected named pipe, got mode %v", fi.Mode())
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("FIFO file still exists after close: %v", err)
	}
}
