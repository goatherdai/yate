package yateproto

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/goatherdai/yate/grant"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAllowlistMatchesGeneratedService(t *testing.T) {
	want := FullMethodNames()
	got := make([]string, 0, len(methodGroups))
	for m := range methodGroups {
		got = append(got, m)
	}
	if len(want) != len(got) {
		t.Fatalf("allowlist has %d methods, service declares %d", len(got), len(want))
	}
	for _, m := range want {
		if _, ok := MethodGroup(m); !ok {
			t.Errorf("generated method %q missing from allowlist", m)
		}
	}
	if len(Yate_ServiceDesc.Methods)+len(Yate_ServiceDesc.Streams) != len(want) {
		t.Fatal("full method names diverged from service descriptor")
	}
}

func TestAllowlistRejectsContainerdShapes(t *testing.T) {
	forbidden := []string{
		"/containerd.services.containers.v1.Containers/Create",
		"/containerd.services.images.v1.Images/Pull",
		"/containerd.services.snapshots.v1.Snapshots/Prepare",
		"/containerd.services.tasks.v1.Tasks/Create",
		"/yate.v1.Yate/CreateContainer",
		"/yate.v1.Yate/SetNamespace",
		"/yate.v1.Yate/PullImage",
		"/yate.v1.Yate/SetFifoDir",
		"/yate.v1.Yate/Mount",
		"/yate.v1.Yate/ExecOCI",
		"/yate.v1.Yate/ExecOCI",
		"/containerd.services.tasks.v1.Tasks/Exec",
		"",
	}
	for _, m := range forbidden {
		if IsAllowed(m) {
			t.Errorf("forbidden method %q is allowed", m)
		}
	}
	if !IsAllowed(Yate_Exec_FullMethodName) {
		t.Error("streaming Exec must be allowed")
	}
	for _, m := range FullMethodNames() {
		if !strings.HasPrefix(m, "/"+ProtocolVersion+".Yate/") {
			t.Errorf("method %q is outside the %s service", m, ProtocolVersion)
		}
	}
}

func TestAllowlistInterceptors(t *testing.T) {
	unary, stream := AllowlistInterceptors()
	hit := false
	uh := func(ctx context.Context, req any) (any, error) { hit = true; return "ok", nil }
	sh := func(srv any, ss grpc.ServerStream) error { hit = true; return nil }

	forbidden := []string{
		"/containerd.services.containers.v1.Containers/Create",
		"/yate.v1.Yate/SetNamespace",
	}
	for _, m := range forbidden {
		_, err := unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: m}, uh)
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("unary %q: got %v, want Unimplemented", m, err)
		}
		err = stream(nil, nil, &grpc.StreamServerInfo{FullMethod: m}, sh)
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("stream %q: got %v, want Unimplemented", m, err)
		}
	}
	if hit {
		t.Fatal("handler was invoked for a forbidden method")
	}

	got, err := unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: Yate_Version_FullMethodName}, uh)
	if err != nil || got != "ok" || !hit {
		t.Fatalf("allowed unary call failed: got=%v err=%v hit=%v", got, err, hit)
	}
	hit = false
	if err := stream(nil, nil, &grpc.StreamServerInfo{FullMethod: Yate_Exec_FullMethodName}, sh); err != nil || !hit {
		t.Fatalf("allowed stream call failed: err=%v hit=%v", err, hit)
	}
}

func TestGrantRoundTrip(t *testing.T) {
	g := grant.Grant{
		Version:       grant.Version,
		Root:          "/workspace",
		WritableRoots: []string{"/workspace/src"},
		DenyPatterns:  []string{".yaah/**"},
		Egress:        grant.EgressDenyAll,
		Limits: grant.Limits{
			MemoryBytes: 1 << 30,
			Pids:        64,
		},
		ImageDigest: "sha256:" + strings.Repeat("12", 32),
		TTLNanos:    600_000_000_000,
	}
	want, err := g.Hash()
	if err != nil {
		t.Fatal(err)
	}
	p := GrantToProto(g)
	if err := p.Validate(); err != nil {
		t.Fatalf("proto grant invalid: %v", err)
	}
	back, err := GrantFromProto(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := back.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round-trip changed grant hash: %q vs %q", got, want)
	}
}

func TestProtoGrantRejectsBadFields(t *testing.T) {
	p := GrantToProto(grant.Grant{
		Version:     grant.Version,
		Root:        "/workspace",
		Egress:      grant.EgressDenyAll,
		ImageDigest: "not-pinned",
		TTLNanos:    60_000_000_000,
	})
	if err := p.Validate(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Validate() = %v, want InvalidArgument", err)
	}
	var nilGrant *Grant
	if err := nilGrant.Validate(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("nil Validate() = %v, want InvalidArgument", err)
	}
	if err := (&Auth{}).RequireAuth(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("empty auth = %v, want Unauthenticated", err)
	}
	if err := (&Auth{SessionId: "s", Token: "t", GrantHash: "h"}).RequireAuth(); err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
}

func TestMethodGroupsCoverEveryGroup(t *testing.T) {
	seen := map[Group]bool{}
	for _, g := range methodGroups {
		seen[g] = true
	}
	for _, g := range []Group{GroupSession, GroupFiles, GroupProcess, GroupLifecycle, GroupWorld} {
		if !seen[g] {
			t.Errorf("group %q has no methods", g)
		}
	}
	if !slices.Contains(FullMethodNames(), Yate_Open_FullMethodName) {
		t.Error("Open missing from full methods")
	}
}
