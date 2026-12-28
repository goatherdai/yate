package server_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goatherdai/yate/client"
	yateproto "github.com/goatherdai/yate/proto"
	"github.com/goatherdai/yate/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type testPKI struct {
	caKey      *ecdsa.PrivateKey
	caCert     *x509.Certificate
	caFile     string
	serverCert string
	serverKey  string
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "yate-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	p := &testPKI{caKey: caKey, caCert: caCert, caFile: filepath.Join(dir, "ca.pem")}
	writeCertPEM(p.caFile, caDER)

	srvDER, srvKey := p.makeLeaf(t, "yate-server", true)
	p.serverCert = filepath.Join(dir, "server.pem")
	p.serverKey = filepath.Join(dir, "server.key")
	writeCertPEM(p.serverCert, srvDER)
	writeKeyPEM(t, p.serverKey, srvKey)
	return p
}

func (p *testPKI) clientPair(t *testing.T, cn string) (string, string) {
	t.Helper()
	der, key := p.makeLeaf(t, cn, false)
	certPath := filepath.Join(p.dir(), cn+".pem")
	keyPath := filepath.Join(p.dir(), cn+".key")
	writeCertPEM(certPath, der)
	writeKeyPEM(t, keyPath, key)
	return certPath, keyPath
}

func (p *testPKI) dir() string { return filepath.Dir(p.caFile) }

func (p *testPKI) makeLeaf(t *testing.T, cn string, isServer bool) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + int64(len(cn))),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func writeCertPEM(path string, der []byte) {
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	_ = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = f.Close()
}

func writeKeyPEM(t *testing.T, path string, key *ecdsa.PrivateKey) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	_ = pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	_ = f.Close()
}

func TestMTLSPeerIdentityTokenBinding(t *testing.T) {
	pki := newTestPKI(t)
	tlsCfg, err := server.ServerTLSConfig(pki.serverCert, pki.serverKey, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := server.NewGRPCServerWithOptions(server.NewService(server.NewFakeDriver(testImageDigest)),
		grpc.Creds(credentials.NewTLS(tlsCfg)))
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()
	addr := lis.Addr().String()

	ctx := t.Context()
	dialMTLS := func(cn string) (*client.Client, yateproto.YateClient, *grpc.ClientConn) {
		certPath, keyPath := pki.clientPair(t, cn)
		opt, err := client.WithMTLS(pki.caFile, certPath, keyPath, "")
		if err != nil {
			t.Fatal(err)
		}
		cli, err := client.Dial(ctx, addr, opt)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cli.Close() })

		rawCreds, err := clientMTLSCreds(pki.caFile, certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		rawConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(rawCreds))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rawConn.Close() })
		return cli, yateproto.NewYateClient(rawConn), rawConn
	}

	cliA, rawA, _ := dialMTLS("client-A")
	if err := cliA.Open(ctx, validGrant()); err != nil {
		t.Fatal(err)
	}
	// Open raw session A so we have raw auth strings.
	ro, err := rawA.Open(ctx, &yateproto.OpenRequest{Grant: yateproto.GrantToProto(validGrant())})
	if err != nil {
		t.Fatal(err)
	}
	authA := &yateproto.Auth{SessionId: ro.SessionId, Token: ro.CapabilityToken, GrantHash: ro.GrantHash}

	// 1. Client B (valid cert from same CA, DIFFERENT cert fingerprint) steals
	// client A's token: every RPC must fail Unauthenticated.
	_, rawB, _ := dialMTLS("client-B")
	if _, err := rawB.ReadFile(ctx, &yateproto.ReadFileRequest{Auth: authA, Path: "/workspace"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("client B using client A's token: %v, want Unauthenticated", err)
	}

	// 2. Same client cert on a NEW TCP connection keeps working (token bound
	// to peer certificate identity, not ephemeral TCP 4-tuple).
	certAPath := filepath.Join(pki.dir(), "client-A.pem")
	keyAPath := filepath.Join(pki.dir(), "client-A.key")
	rawCredsSameCert, err := clientMTLSCreds(pki.caFile, certAPath, keyAPath)
	if err != nil {
		t.Fatal(err)
	}
	reConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(rawCredsSameCert))
	if err != nil {
		t.Fatal(err)
	}
	defer reConn.Close()
	reRaw := yateproto.NewYateClient(reConn)
	if _, err := reRaw.Stat(ctx, &yateproto.StatRequest{Auth: authA, Path: "/workspace"}); err != nil {
		t.Fatalf("same client cert on new connection rejected: %v", err)
	}

	// 3. A peer with no client certificate cannot connect.
	noCertTLS := &tls.Config{RootCAs: nil, MinVersion: tls.VersionTLS12}
	pool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(pki.caFile)
	pool.AppendCertsFromPEM(caPEM)
	noCertTLS.RootCAs = pool
	noCertCreds := credentials.NewTLS(noCertTLS)
	anonConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(noCertCreds))
	if err != nil {
		t.Fatal(err)
	}
	defer anonConn.Close()
	if _, err := yateproto.NewYateClient(anonConn).Stat(ctx, &yateproto.StatRequest{Path: "/workspace"}); err == nil {
		t.Fatal("client without certificate succeeded")
	}
}

func clientMTLSCreds(caFile, certFile, keyFile string) (credentials.TransportCredentials, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(&tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
	}), nil
}
