package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/goatherdai/yate/client"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestSignedSealedArtifactsAndTamperDetection(t *testing.T) {
	addr, _ := startFakeTCPServerAddr(t)
	cli, err := client.Dial(t.Context(), addr, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	g := validGrant()
	if err := cli.Open(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	defer cli.Destroy(t.Context())
	if err := cli.Create(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(t.Context(), "/workspace/src/a.txt", []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	base, err := cli.Capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteFile(t.Context(), "/workspace/src/b.txt", []byte("delta"), 0o644); err != nil {
		t.Fatal(err)
	}
	diff, err := cli.DiffSinceBaseline(t.Context(), base, 0)
	if err != nil {
		t.Fatalf("DiffSinceBaseline (auto-verified): %v", err)
	}
	sealed, err := cli.Seal(t.Context(), base)
	if err != nil || sealed.Signature == "" {
		t.Fatalf("Seal = %+v, %v", sealed, err)
	}

	// Tampering with entry bytes breaks verification.
	tampered := &yateproto.SealedDelta{
		Base:            diff.Delta.GetBase(),
		Post:            diff.Delta.GetPost(),
		Digest:          diff.Delta.GetDigest(),
		Signature:       diff.Delta.GetSignature(),
		BaseImageDigest: diff.Delta.GetBaseImageDigest(),
		PostImageDigest: diff.Delta.GetPostImageDigest(),
		Entries:         make([]*yateproto.DeltaEntry, 0, len(diff.Delta.Entries)),
	}
	for _, e := range diff.Delta.Entries {
		tampered.Entries = append(tampered.Entries, &yateproto.DeltaEntry{
			Op: e.GetOp(), Path: e.GetPath(), Data: append([]byte(nil), e.GetData()...), Mode: e.GetMode(),
		})
	}
	if len(tampered.Entries) > 0 {
		tampered.Entries[0].Data = append(tampered.Entries[0].Data, 'X')
	}
	if err := cli.VerifySealedDelta(tampered); err == nil {
		t.Fatal("VerifySealedDelta accepted modified entry content")
	}
	// Tampering with post digest breaks binding.
	tPost := &yateproto.SealedDelta{
		Base: sealed.GetBase(), Post: &yateproto.StateToken{Id: "x", Digest: "sha256:dead"},
		Digest: sealed.GetDigest(), Signature: sealed.GetSignature(),
	}
	if err := cli.VerifySealedDelta(tPost); err == nil {
		t.Fatal("VerifySealedDelta accepted changed post state digest")
	}

	// Cross-session key separation: a different session's MAC key cannot verify.
	cli2, err := client.Dial(t.Context(), addr, client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()
	if err := cli2.Open(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	defer cli2.Destroy(t.Context())
	if err := cli2.VerifySealedDelta(sealed); err == nil {
		t.Fatal("sealed delta verified under another session's key")
	}

	// Token rotation preserves the session MAC key, so post-rotation Seal verifies.
	if err := cli.Rotate(t.Context()); err != nil {
		t.Fatal(err)
	}
	rotSealed, err := cli.Seal(t.Context(), base)
	if err != nil {
		t.Fatalf("Seal after token rotation failed MAC verification: %v", err)
	}
	if rotSealed.Digest != sealed.Digest {
		t.Fatalf("delta digest changed across rotation: %q vs %q", rotSealed.Digest, sealed.Digest)
	}
}

func startFakeTCPServerAddr(t *testing.T) (string, *grpc.Server) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := server.NewGRPCServer(server.NewService(server.NewFakeDriver(testImageDigest)))
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop(); _ = lis.Close() })
	return lis.Addr().String(), gs
}

type stripMACKeyServer struct {
	yateproto.UnimplementedYateServer
	inner yateproto.YateServer
}

func (s *stripMACKeyServer) Version(ctx context.Context, r *yateproto.VersionRequest) (*yateproto.VersionResponse, error) {
	return s.inner.Version(ctx, r)
}
func (s *stripMACKeyServer) Probe(ctx context.Context, r *yateproto.ProbeRequest) (*yateproto.ProbeResponse, error) {
	return s.inner.Probe(ctx, r)
}
func (s *stripMACKeyServer) Open(ctx context.Context, r *yateproto.OpenRequest) (*yateproto.OpenResponse, error) {
	resp, err := s.inner.Open(ctx, r)
	if resp != nil {
		resp.SessionMacKey = nil
	}
	return resp, err
}
func (s *stripMACKeyServer) Stat(ctx context.Context, r *yateproto.StatRequest) (*yateproto.StatResponse, error) {
	return s.inner.Stat(ctx, r)
}
func (s *stripMACKeyServer) Destroy(ctx context.Context, r *yateproto.DestroyRequest) (*yateproto.DestroyResponse, error) {
	return s.inner.Destroy(ctx, r)
}

func TestClientRefusesServerWithoutSessionMACKey(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inner := server.NewService(server.NewFakeDriver(testImageDigest))
	gs := server.NewGRPCServerWithOptions(server.NewService(server.NewFakeDriver(testImageDigest)))
	_ = gs
	// Build plain grpc server registering wrapper service directly with allowlist interceptors.
	unary, stream := yateproto.AllowlistInterceptors()
	gs = grpc.NewServer(grpc.ChainUnaryInterceptor(unary), grpc.ChainStreamInterceptor(stream))
	yateproto.RegisterYateServer(gs, &stripMACKeyServer{inner: inner})
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	cli, err := client.Dial(t.Context(), lis.Addr().String(), client.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.Open(t.Context(), validGrant()); err == nil || !strings.Contains(err.Error(), "MAC key") {
		t.Fatalf("Open succeeded without server session MAC key: %v", err)
	}
}

func TestCanonicalDeltaDigestOrderIndependent(t *testing.T) {
	a := &yateproto.SealedDelta{Entries: []*yateproto.DeltaEntry{
		{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/z", Data: []byte("1")},
		{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/a", Data: []byte("2")},
	}}
	b := &yateproto.SealedDelta{Entries: []*yateproto.DeltaEntry{
		{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/a", Data: []byte("2")},
		{Op: yateproto.DeltaEntry_OP_WRITE, Path: "/z", Data: []byte("1")},
	}}
	key := bytes.Repeat([]byte("k"), 32)
	if err := yateproto.SealDelta(key, a); err != nil {
		t.Fatal(err)
	}
	if err := yateproto.SealDelta(key, b); err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest || a.Signature != b.Signature {
		t.Fatal("entry ordering changed canonical delta digest/signature")
	}
}

func TestMTLSCertificatePinning(t *testing.T) {
	pki := newTestPKI(t)
	serverPin, err := server.CertFingerprintFile(pki.serverCert)
	if err != nil {
		t.Fatal(err)
	}
	certA, keyA := pki.clientPair(t, "client-PinA")
	certB, keyB := pki.clientPair(t, "client-Other")
	pinA, err := server.CertFingerprintFile(certA)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("server client-cert pin allowlist", func(t *testing.T) {
		baseTLS, err := server.ServerTLSConfig(pki.serverCert, pki.serverKey, pki.caFile)
		if err != nil {
			t.Fatal(err)
		}
		pinnedTLS := server.PinClientCerts(baseTLS, []string{pinA})
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gs := server.NewGRPCServerWithOptions(server.NewService(server.NewFakeDriver(testImageDigest)),
			grpc.Creds(credentials.NewTLS(pinnedTLS)))
		go func() { _ = gs.Serve(lis) }()
		defer gs.Stop()

		optA, err := client.WithMTLS(pki.caFile, certA, keyA, "")
		if err != nil {
			t.Fatal(err)
		}
		cliA, err := client.Dial(t.Context(), lis.Addr().String(), optA)
		if err != nil {
			t.Fatal(err)
		}
		defer cliA.Close()
		if err := cliA.Open(t.Context(), validGrant()); err != nil {
			t.Fatalf("pinned client A rejected: %v", err)
		}
		_ = cliA.Destroy(t.Context())

		optB, err := client.WithMTLS(pki.caFile, certB, keyB, "")
		if err != nil {
			t.Fatal(err)
		}
		cliB, err := client.Dial(t.Context(), lis.Addr().String(), optB)
		if err != nil {
			t.Fatal(err)
		}
		defer cliB.Close()
		// TLS alerts intentionally report generic bad_certificate to the peer
		// rather than leaking pin internals over the network.
		if err := cliB.Open(t.Context(), validGrant()); err == nil || !strings.Contains(err.Error(), "tls: bad certificate") {
			t.Fatalf("unpinned client B accepted by pinned server (or unexpected error): %v", err)
		}
	})

	t.Run("client server-cert pin", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		baseTLS, err := server.ServerTLSConfig(pki.serverCert, pki.serverKey, pki.caFile)
		if err != nil {
			t.Fatal(err)
		}
		gs := server.NewGRPCServerWithOptions(server.NewService(server.NewFakeDriver(testImageDigest)),
			grpc.Creds(credentials.NewTLS(baseTLS)))
		go func() { _ = gs.Serve(lis) }()
		defer gs.Stop()

		optOK, err := client.WithMTLSPinning(pki.caFile, certB, keyB, "", serverPin)
		if err != nil {
			t.Fatal(err)
		}
		cliOK, err := client.Dial(t.Context(), lis.Addr().String(), optOK)
		if err != nil {
			t.Fatal(err)
		}
		defer cliOK.Close()
		if _, err := cliOK.Probe(t.Context(), testImageDigest); err != nil {
			t.Fatalf("correct server cert pin rejected: %v", err)
		}

		wrongPin := strings.Repeat("0", 64)
		optBad, err := client.WithMTLSPinning(pki.caFile, certB, keyB, "", wrongPin)
		if err != nil {
			t.Fatal(err)
		}
		cliBad, err := client.Dial(t.Context(), lis.Addr().String(), optBad)
		if err != nil {
			t.Fatal(err)
		}
		defer cliBad.Close()
		if _, err := cliBad.Probe(t.Context(), testImageDigest); err == nil || !strings.Contains(err.Error(), "pin mismatch") {
			t.Fatalf("wrong server cert pin accepted: %v", err)
		}
	})
}

func TestAuditExportReproducibleAndTamperEvident(t *testing.T) {
	lines := []string{
		`{"time":"2026-01-01T00:00:03Z","method":"Exec","session_id":"s2","command_hash":"sha256:aa","outcome":"ok"}`,
		`{"time":"2026-01-01T00:00:01Z","method":"Open","session_id":"s1","grant_hash":"sha256:bb","outcome":"ok"}`,
		`{"time":"2026-01-01T00:00:02Z","method":"WriteFile","session_id":"s1","outcome":"denied"}`,
	}
	in := strings.Join(lines, "\n") + "\n"
	var out1, out2 bytes.Buffer
	sum1, err := server.ExportAudit(strings.NewReader(in), &out1)
	if err != nil {
		t.Fatal(err)
	}
	sum2, err := server.ExportAudit(strings.NewReader(in), &out2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out1.Bytes(), out2.Bytes()) || sum1.FileSHA256 != sum2.FileSHA256 || sum1.ChainRoot != sum2.ChainRoot {
		t.Fatal("audit export is not byte-for-byte reproducible")
	}
	vsum, err := server.VerifyAuditExport(bytes.NewReader(out1.Bytes()))
	if err != nil {
		t.Fatalf("valid export failed verification: %v", err)
	}
	if vsum != sum1 {
		t.Fatalf("Verify summary %+v != export summary %+v", vsum, sum1)
	}

	// Tamper with one field value in the exported JSONL.
	tampered := strings.Replace(out1.String(), `"method":"Open"`, `"method":"OpenX"`, 1)
	if _, err := server.VerifyAuditExport(strings.NewReader(tampered)); err == nil {
		t.Fatal("tampered event passed chain verification")
	}
	// Drop a middle line -> chain breaks.
	exportLines := strings.Split(strings.TrimSpace(out1.String()), "\n")
	dropped := exportLines[0] + "\n" + exportLines[2] + "\n"
	if _, err := server.VerifyAuditExport(strings.NewReader(dropped)); err == nil {
		t.Fatal("dropped record passed chain verification")
	}
	// Malformed input fails closed instead of silently skipping.
	if _, err := server.ExportAudit(strings.NewReader("{bad json\n"), &bytes.Buffer{}); err == nil {
		t.Fatal("malformed audit input line silently ignored")
	}
	// Round-trip JSON shape is valid JSON per line.
	var obj map[string]any
	if err := json.Unmarshal(bytes.Split(out1.Bytes(), []byte("\n"))[0], &obj); err != nil {
		t.Fatal(err)
	}
}
