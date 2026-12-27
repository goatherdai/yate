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

	"github.com/goatherdai/yate/server"
)

func runServePlatform(address, driverKind, image, imageDigest, containerdAddress, namespace string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Bind before starting so a bind failure never leaves a half-initialized
	// listener. CheckListenAddress has already refused non-loopback binds.
	lis, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	return serveOn(ctx, lis, driverKind, image, imageDigest, containerdAddress, namespace)
}

func serveOn(ctx context.Context, lis net.Listener, driverKind, image, imageDigest, containerdAddress, namespace string) error {
	var drv server.Driver
	switch driverKind {
	case "croft":
		c, err := server.NewCroftDriver(server.CroftConfig{
			Address:     containerdAddress,
			Namespace:   namespace,
			Image:       image,
			ImageDigest: imageDigest,
		})
		if err != nil {
			_ = lis.Close()
			return err
		}
		drv = c
	case "fake":
		drv = server.NewFakeDriver(imageDigest)
	default:
		_ = lis.Close()
		return fmt.Errorf("unknown driver %q (want croft or fake)", driverKind)
	}

	gs := server.NewGRPCServer(server.NewService(drv))
	defer gs.Stop()

	startup, _ := json.Marshal(map[string]any{
		"address":   lis.Addr().String(),
		"driver":    driverKind,
		"image":     image,
		"transport": "plaintext-loopback",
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
