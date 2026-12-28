package server

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ServerTLSConfig builds an mTLS server TLS configuration that requires and
// verifies client certificates signed by clientCAFile.
func ServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("client CA %q contained no usable certificates", clientCAFile)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// PinClientCerts clones base and adds an exact client-certificate fingerprint
// allowlist on top of CA verification. An empty pins list returns a clone with
// CA-only mTLS unchanged. A pin list that fails hex validation is rejected by
// refusing every client rather than silently disabling pinning.
func PinClientCerts(base *tls.Config, clientCertSHA256Pins []string) *tls.Config {
	clone := base.Clone()
	if len(clientCertSHA256Pins) == 0 {
		return clone
	}
	allowed := map[string]bool{}
	valid := true
	for _, p := range clientCertSHA256Pins {
		n := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), ":", ""))
		if len(n) != 64 {
			valid = false
			break
		}
		if _, err := hex.DecodeString(n); err != nil {
			valid = false
			break
		}
		allowed[n] = true
	}
	clone.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if !valid {
			return errors.New("server configured with an invalid client certificate pin")
		}
		if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
			return errors.New("no verified client certificate chain")
		}
		sum := sha256.Sum256(verifiedChains[0][0].Raw)
		if !allowed[hex.EncodeToString(sum[:])] {
			return errors.New("client certificate fingerprint is not pinned by this server")
		}
		return nil
	}
	return clone
}

// CertFingerprintFile computes the lowercase hex SHA-256 fingerprint of the
// first certificate in a PEM file (helper for operator pin config).
func CertFingerprintFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", errors.New("no PEM block")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
