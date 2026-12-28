//go:build linux

package server_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestUnixSocketPeerCredIdentity(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "yate-uds-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "yate.sock")

	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := server.WrapPeerCredListener(lis)
	gs := server.NewGRPCServer(server.NewService(server.NewFakeDriver(testImageDigest)))
	go func() { _ = gs.Serve(wrapped) }()
	defer gs.Stop()

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx := t.Context()
	raw := yateproto.NewYateClient(conn)
	resp, err := raw.Open(ctx, &yateproto.OpenRequest{Grant: yateproto.GrantToProto(validGrant())})
	if err != nil {
		t.Fatal(err)
	}
	auth := &yateproto.Auth{SessionId: resp.SessionId, Token: resp.CapabilityToken, GrantHash: resp.GrantHash}
	// Subsequent RPCs over the UDS match the SO_PEERCRED-bound identity.
	if _, err := raw.Stat(ctx, &yateproto.StatRequest{Auth: auth, Path: "/workspace"}); err != nil {
		t.Fatalf("Stat over UDS failed: %v", err)
	}
}
