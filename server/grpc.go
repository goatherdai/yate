package server

import (
	yateproto "github.com/goatherdai/yate/proto"
	"google.golang.org/grpc"
)

// NewGRPCServer builds a gRPC server with the method-allowlist interceptors
// wired and the closed Yate service registered.
func NewGRPCServer(svc *Service) *grpc.Server {
	return NewGRPCServerWithOptions(svc)
}

// NewGRPCServerWithOptions appends caller-supplied server options (such as
// transport credentials) while keeping allowlist interceptors enforced.
func NewGRPCServerWithOptions(svc *Service, extra ...grpc.ServerOption) *grpc.Server {
	unary, stream := yateproto.AllowlistInterceptors()
	opts := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(unary),
		grpc.ChainStreamInterceptor(stream),
	}
	opts = append(opts, extra...)
	s := grpc.NewServer(opts...)
	yateproto.RegisterYateServer(s, svc)
	return s
}
