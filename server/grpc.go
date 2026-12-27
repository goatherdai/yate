package server

import (
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc"
)

// NewGRPCServer builds a gRPC server with the method-allowlist interceptors
// wired and the closed Yate service registered.
func NewGRPCServer(svc *Service) *grpc.Server {
	unary, stream := yateproto.AllowlistInterceptors()
	s := grpc.NewServer(
		grpc.UnaryInterceptor(unary),
		grpc.StreamInterceptor(stream),
	)
	yateproto.RegisterYateServer(s, svc)
	return s
}
