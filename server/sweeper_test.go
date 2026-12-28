package server_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type countingWrapDriver struct {
	server.Driver
	count *atomic.Int32
}

func (d *countingWrapDriver) Open(ctx context.Context, sessionID string, g grant.Grant, macKey []byte) (server.Session, error) {
	sess, err := d.Driver.Open(ctx, sessionID, g, macKey)
	if err != nil {
		return nil, err
	}
	return &wrapSession{Session: sess, count: d.count}, nil
}

type wrapSession struct {
	server.Session
	count *atomic.Int32
}

func (w *wrapSession) Destroy(ctx context.Context) error {
	w.count.Add(1)
	return w.Session.Destroy(ctx)
}

func TestSweepIdleAndTTLWithFakeClock(t *testing.T) {
	fd := server.NewFakeDriver(testImageDigest)
	var destroyCount atomic.Int32
	wrap := &countingWrapDriver{Driver: fd, count: &destroyCount}
	svc := server.NewService(wrap)
	svc.SetIdleTimeout(3 * time.Minute)
	svc.SetMaxSessionTTL(10 * time.Minute)

	base := time.Unix(1_700_000_000, 0)
	svc.SetClock(func() time.Time { return base })
	_, cli, _ := startServiceOnTCP(t, svc)

	g := validGrant() // TTL 10m
	rA, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)})
	if err != nil {
		t.Fatal(err)
	}
	authA := &yateproto.Auth{SessionId: rA.SessionId, Token: rA.CapabilityToken, GrantHash: rA.GrantHash}

	// Idle 2m then use RPC -> resets idle clock.
	base = base.Add(2 * time.Minute)
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: authA, Path: "/workspace"}); err != nil {
		t.Fatal(err)
	}
	base = base.Add(30 * time.Second)
	if n := svc.Sweep(); n != 0 {
		t.Fatalf("Sweep after 30s post-activity reaped %d sessions, want 0", n)
	}
	// Advance past 3m idle -> reaped.
	base = base.Add(2*time.Minute + 45*time.Second)
	if n := svc.Sweep(); n != 1 {
		t.Fatalf("Sweep after 3m15s idle reaped %d, want 1", n)
	}
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: authA, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("idle-reaped token still accepted: %v", err)
	}
	// Container destroy eventually runs.
	deadline := time.Now().Add(2 * time.Second)
	for destroyCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if destroyCount.Load() == 0 {
		t.Fatal("idle sweep did not destroy backing session container")
	}
}

func TestStartSweeperReapsIdleInBackground(t *testing.T) {
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	svc.SetIdleTimeout(40 * time.Millisecond)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	svc.StartSweeper(ctx, 10*time.Millisecond)
	_, cli, _ := startServiceOnTCP(t, svc)

	r, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(validGrant())})
	if err != nil {
		t.Fatal(err)
	}
	auth := &yateproto.Auth{SessionId: r.SessionId, Token: r.CapabilityToken, GrantHash: r.GrantHash}

	deadline := time.Now().Add(2 * time.Second)
	for svc.ActiveSessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := svc.ActiveSessions(); got != 0 {
		t.Fatalf("background sweeper left %d idle sessions active", got)
	}
	if _, err := cli.Stat(t.Context(), &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("idle-reaped session token still valid: %v", err)
	}
}

func TestMaxSessionTTLAndSessionCap(t *testing.T) {
	svc := server.NewService(server.NewFakeDriver(testImageDigest))
	svc.SetMaxSessionTTL(5 * time.Minute)
	svc.SetMaxSessions(2)
	_, cli, _ := startServiceOnTCP(t, svc)

	g := validGrant()
	g.TTLNanos = int64(20 * time.Minute)
	if _, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("TTL exceeding server max accepted: %v, want InvalidArgument", err)
	}

	g.TTLNanos = int64(3 * time.Minute)
	for i := 0; i < 2; i++ {
		if _, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)}); err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
	}
	if _, err := cli.Open(t.Context(), &yateproto.OpenRequest{Grant: yateproto.GrantToProto(g)}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("third session over maxSessions=2: %v, want ResourceExhausted", err)
	}
}
