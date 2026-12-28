package server_test

import (
	"context"
	"net"
	"strings"
	"testing"

	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// TestClosedSurfaceMessageInspection walks concrete request messages on the
// closed Yate service and asserts none carry OCI, containerd, namespace, mount,
// FIFO or client-supplied spec fields, and none other than Open carry a Grant.
func TestClosedSurfaceMessageInspection(t *testing.T) {
	samples := []struct {
		method string
		msg    interface{ ProtoReflect() protoreflect.Message }
	}{
		{"Open", &yateproto.OpenRequest{}},
		{"Probe", &yateproto.ProbeRequest{}},
		{"Create", &yateproto.CreateRequest{}},
		{"Rotate", &yateproto.RotateRequest{}},
		{"Destroy", &yateproto.DestroyRequest{}},
		{"ReadFile", &yateproto.ReadFileRequest{}},
		{"WriteFile", &yateproto.WriteFileRequest{}},
		{"Append", &yateproto.AppendRequest{}},
		{"ReadRange", &yateproto.ReadRangeRequest{}},
		{"Stat", &yateproto.StatRequest{}},
		{"ReadDir", &yateproto.ReadDirRequest{}},
		{"Remove", &yateproto.RemoveRequest{}},
		{"RemoveAll", &yateproto.RemoveAllRequest{}},
		{"MkdirAll", &yateproto.MkdirAllRequest{}},
		{"Move", &yateproto.MoveRequest{}},
		{"Copy", &yateproto.CopyRequest{}},
		{"ExecStart", &yateproto.ExecSpec{}},
		{"Capture", &yateproto.CaptureRequest{}},
		{"DiffSinceBaseline", &yateproto.DiffRequest{}},
		{"ApplyOut", &yateproto.ApplyOutRequest{}},
		{"Seal", &yateproto.SealRequest{}},
		{"Pause", &yateproto.WorldRequest{}},
	}
	forbiddenSubstrings := []string{
		"namespace", "oci", "mount", "fifo", "privileged", "runtime",
		"snapshotter", "seccomp", "container", "cgroup",
	}
	for _, s := range samples {
		md := s.msg.ProtoReflect().Descriptor()
		for i := 0; i < md.Fields().Len(); i++ {
			f := md.Fields().Get(i)
			fname := strings.ToLower(string(f.Name()))
			for _, bad := range forbiddenSubstrings {
				if strings.Contains(fname, bad) {
					t.Errorf("%s.%s exposes containerd/OCI concept %q", md.Name(), f.Name(), bad)
				}
			}
			if s.method != "Open" && f.Message() != nil && strings.Contains(strings.ToLower(string(f.Message().Name())), "grant") {
				t.Errorf("%s carries a Grant message outside Open", md.Name())
			}
		}
	}
	// Only OpenRequest embeds Grant directly.
	openMD := (&yateproto.OpenRequest{}).ProtoReflect().Descriptor()
	foundGrant := false
	for i := 0; i < openMD.Fields().Len(); i++ {
		f := openMD.Fields().Get(i)
		if f.Message() != nil && strings.Contains(string(f.Message().Name()), "Grant") {
			foundGrant = true
		}
	}
	if !foundGrant {
		t.Fatal("OpenRequest must embed Grant")
	}
}

func TestRogueServiceMethodRejectedByAllowlist(t *testing.T) {
	hit := false
	unary, stream := yateproto.AllowlistInterceptors()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.UnaryInterceptor(unary), grpc.StreamInterceptor(stream))
	fullMethod := "/containerd.services.containers.v1.Containers/Create"
	gs.RegisterService(&grpc.ServiceDesc{
		ServiceName: "containerd.services.containers.v1.Containers",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Create",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				return interceptor(ctx, nil, &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethod},
					func(ctx context.Context, req any) (any, error) { hit = true; return nil, nil })
			},
		}},
	}, struct{}{})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Invoke the real registered full method name.
	err = conn.Invoke(t.Context(), fullMethod, nil, nil)
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("rogue containerd method returned %v, want Unimplemented", err)
	}
	if hit {
		t.Fatal("rogue handler executed despite allowlist interceptor")
	}
}
