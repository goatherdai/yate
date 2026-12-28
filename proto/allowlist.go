// Package yateproto holds the frozen gRPC wire contract and its method
// allowlist. It depends only on protobuf, gRPC and yate/grant — never on
// containerd, OCI, or OS-specific packages.
package yateproto

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ProtocolVersion is bumped only on a breaking wire change.
const ProtocolVersion = "yate.v1"

// ServiceVersion is the implementation version reported by Version/Probe.
const ServiceVersion = "0.3.0"

// EnforcementEvidence is the honest containment claim for every remote world.
// A yate never claims syscall-deny parity with a host paddock.
const EnforcementEvidence = "ContainContained"

// Group classifies a wire operation.
type Group string

const (
	GroupSession   Group = "session"
	GroupFiles     Group = "files"
	GroupProcess   Group = "process"
	GroupLifecycle Group = "lifecycle"
	GroupWorld     Group = "world"
)

var methodGroups = map[string]Group{
	Yate_Version_FullMethodName:           GroupSession,
	Yate_Open_FullMethodName:              GroupSession,
	Yate_Probe_FullMethodName:             GroupSession,
	Yate_Create_FullMethodName:            GroupSession,
	Yate_Destroy_FullMethodName:           GroupSession,
	Yate_Rotate_FullMethodName:            GroupSession,
	Yate_ReadFile_FullMethodName:          GroupFiles,
	Yate_WriteFile_FullMethodName:         GroupFiles,
	Yate_Append_FullMethodName:            GroupFiles,
	Yate_ReadRange_FullMethodName:         GroupFiles,
	Yate_Stat_FullMethodName:              GroupFiles,
	Yate_Lstat_FullMethodName:             GroupFiles,
	Yate_ReadDir_FullMethodName:           GroupFiles,
	Yate_Remove_FullMethodName:            GroupFiles,
	Yate_RemoveAll_FullMethodName:         GroupFiles,
	Yate_MkdirAll_FullMethodName:          GroupFiles,
	Yate_Move_FullMethodName:              GroupFiles,
	Yate_Copy_FullMethodName:              GroupFiles,
	Yate_Exec_FullMethodName:              GroupProcess,
	Yate_Bootstrap_FullMethodName:         GroupLifecycle,
	Yate_Capture_FullMethodName:           GroupLifecycle,
	Yate_DiffSinceBaseline_FullMethodName: GroupLifecycle,
	Yate_ApplyOut_FullMethodName:          GroupLifecycle,
	Yate_Seal_FullMethodName:              GroupLifecycle,
	Yate_Pause_FullMethodName:             GroupWorld,
	Yate_Resume_FullMethodName:            GroupWorld,
	Yate_Checkpoint_FullMethodName:        GroupWorld,
	Yate_Reclaim_FullMethodName:           GroupWorld,
	Yate_Capabilities_FullMethodName:      GroupWorld,
}

// ServiceMethodNames returns every method declared on the Yate service,
// including streaming methods, derived directly from the generated descriptor.
func ServiceMethodNames() []string {
	out := make([]string, 0, len(Yate_ServiceDesc.Methods)+len(Yate_ServiceDesc.Streams))
	for _, m := range Yate_ServiceDesc.Methods {
		out = append(out, m.MethodName)
	}
	for _, s := range Yate_ServiceDesc.Streams {
		out = append(out, s.StreamName)
	}
	return out
}

// FullMethodNames returns the gRPC full method names of the closed surface.
func FullMethodNames() []string {
	out := make([]string, 0, len(methodGroups))
	for _, name := range ServiceMethodNames() {
		out = append(out, "/"+Yate_ServiceDesc.ServiceName+"/"+name)
	}
	return out
}

// IsAllowed reports whether fullMethod is part of the frozen contract.
func IsAllowed(fullMethod string) bool {
	_, ok := methodGroups[fullMethod]
	return ok
}

// MethodGroup returns the group of an allowed method.
func MethodGroup(fullMethod string) (Group, bool) {
	g, ok := methodGroups[fullMethod]
	return g, ok
}

// AllowlistInterceptors rejects any gRPC method outside the frozen contract
// before it reaches a handler or auth check. Both unary and stream calls are
// covered so no containerd-shaped passthrough can be registered by accident.
func AllowlistInterceptors() (grpc.UnaryServerInterceptor, grpc.StreamServerInterceptor) {
	check := func(fullMethod string) error {
		if !IsAllowed(fullMethod) {
			return status.Errorf(codes.Unimplemented, "method %q is not part of the %s contract", fullMethod, ProtocolVersion)
		}
		return nil
	}
	unary := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := check(info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
	stream := func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := check(info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}
	return unary, stream
}

// RequireAuth extracts and validates the presence of session auth fields.
// Actual token verification belongs to the server's session manager.
func (a *Auth) RequireAuth() error {
	if a == nil || a.SessionId == "" || a.Token == "" || a.GrantHash == "" {
		return status.Error(codes.Unauthenticated, "missing session auth")
	}
	return nil
}

// Validate returns an error if the wire grant does not match yate's neutral
// schema. It is used at Open before any session state is created.
func (g *Grant) Validate() error {
	if g == nil {
		return status.Error(codes.InvalidArgument, "missing grant")
	}
	converted, err := GrantFromProto(g)
	if err != nil {
		return status.Error(codes.InvalidArgument, fmt.Sprintf("invalid grant: %v", err))
	}
	if _, err := converted.Hash(); err != nil {
		return status.Error(codes.InvalidArgument, fmt.Sprintf("invalid grant: %v", err))
	}
	return nil
}
