//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func runServePlatform(o serveOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var lis net.Listener
	var err error
	transport := "plaintext-loopback"
	if o.unixSocket != "" {
		lis, err = net.Listen("unix", o.unixSocket)
		transport = "unix-so_peercred"
	} else {
		lis, err = net.Listen("tcp", o.address)
	}
	if err != nil {
		return err
	}
	if o.unixSocket != "" {
		lis = server.WrapPeerCredListener(lis)
		defer os.Remove(o.unixSocket)
	}
	return serveOn(ctx, lis, o, transport)
}

func serveOn(ctx context.Context, lis net.Listener, o serveOptions, transport string) error {
	var drv server.Driver
	switch o.driverKind {
	case "croft":
		c, err := server.NewCroftDriver(server.CroftConfig{
			Address:     o.containerdAddr,
			Namespace:   o.namespace,
			Image:       o.image,
			ImageDigest: o.imageDigest,
		})
		if err != nil {
			_ = lis.Close()
			return err
		}
		drv = c
	case "fake":
		drv = server.NewFakeDriver(o.imageDigest)
	default:
		_ = lis.Close()
		return fmt.Errorf("unknown driver %q (want croft or fake)", o.driverKind)
	}

	svc := server.NewService(drv)
	svc.SetIdleTimeout(o.idleTimeout)
	svc.SetMaxSessionTTL(o.maxSessionTTL)
	svc.SetMaxSessions(o.maxSessions)
	svc.StartSweeper(ctx, time.Minute)
	if o.auditLog != "" {
		al, err := server.NewFileAuditLogger(o.auditLog)
		if err != nil {
			_ = lis.Close()
			return err
		}
		svc.SetAuditLogger(al)
		defer al.Close()
	}

	grpcOpts := []grpc.ServerOption{}
	if o.tlsCert != "" {
		tcfg, err := server.ServerTLSConfig(o.tlsCert, o.tlsKey, o.clientCA)
		if err != nil {
			_ = lis.Close()
			return err
		}
		tlsConfig := server.PinClientCerts(tcfg, o.pinClientSHA256)
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(tlsConfig)))
		transport = "mtls"
	}

	gs := server.NewGRPCServerWithOptions(svc, grpcOpts...)
	defer gs.Stop()

	startup, _ := json.Marshal(map[string]any{
		"address":          lis.Addr().String(),
		"driver":           o.driverKind,
		"image":            o.image,
		"transport":        transport,
		"max_sessions":     o.maxSessions,
		"idle_timeout_sec": int64(o.idleTimeout / time.Second),
		"pinned_clients":   len(o.pinClientSHA256),
	})
	fmt.Fprintln(os.Stderr, string(startup))

	errCh := make(chan error, 1)
	go func() { errCh <- gs.Serve(lis) }()
	select {
	case <-ctx.Done():
		gs.GracefulStop()
		return nil
	case err := <-errCh:
		return err
	}
}
