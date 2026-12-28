package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// PeerIdentityAddr is a net.Addr carrying SO_PEERCRED credentials for Unix
// domain socket connections. It is surfaced through gRPC's peer.FromContext
// so both unary and streaming RPCs can verify the peer's OS identity.
type PeerIdentityAddr struct {
	NetName string
	AddrStr string
	UID     uint32
	PID     int32
}

func (a *PeerIdentityAddr) Network() string { return a.NetName }
func (a *PeerIdentityAddr) String() string  { return a.AddrStr }

// peerIdentity returns the peer identity bound to capability tokens:
//   - mTLS: "mtls:sha256:<hex>" of the verified client leaf certificate
//   - Unix socket: "uid:<uid>" from SO_PEERCRED
//   - Plaintext loopback (explicit dev mode only): "loopback"
func peerIdentity(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return "loopback", nil
	}
	if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
		if len(tlsInfo.State.PeerCertificates) == 0 {
			return "", status.Error(codes.Unauthenticated, "mTLS peer presented no client certificate")
		}
		sum := sha256.Sum256(tlsInfo.State.PeerCertificates[0].Raw)
		return "mtls:sha256:" + hex.EncodeToString(sum[:]), nil
	}
	if addr, ok := p.Addr.(*PeerIdentityAddr); ok {
		return fmt.Sprintf("uid:%d", addr.UID), nil
	}
	return "loopback", nil
}

// peerPID extracts the connecting process PID when known (Unix peer creds),
// for audit records.
func peerPID(ctx context.Context) int32 {
	if p, ok := peer.FromContext(ctx); ok {
		if addr, ok := p.Addr.(*PeerIdentityAddr); ok {
			return addr.PID
		}
	}
	return 0
}

// activeExecRegistry tracks cancellable exec contexts per session so token
// revocation or expiry kills in-flight command streams immediately.
type activeExecRegistry struct {
	mu     sync.Mutex
	bySess map[string]map[uint64]context.CancelFunc
	nextID uint64
}

func newActiveExecRegistry() *activeExecRegistry {
	return &activeExecRegistry{bySess: map[string]map[uint64]context.CancelFunc{}}
}

func (r *activeExecRegistry) add(sessionID string, cancel context.CancelFunc) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	id := r.nextID
	m, ok := r.bySess[sessionID]
	if !ok {
		m = map[uint64]context.CancelFunc{}
		r.bySess[sessionID] = m
	}
	m[id] = cancel
	return id
}

func (r *activeExecRegistry) remove(sessionID string, id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.bySess[sessionID]; ok {
		delete(m, id)
		if len(m) == 0 {
			delete(r.bySess, sessionID)
		}
	}
}

func (r *activeExecRegistry) cancelSession(sessionID string) {
	r.mu.Lock()
	cancels := r.bySess[sessionID]
	delete(r.bySess, sessionID)
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// constantTimeEqual compares strings in constant time relative to length.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var _ net.Addr = (*PeerIdentityAddr)(nil)
