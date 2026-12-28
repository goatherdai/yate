package client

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

	"google.golang.org/grpc/credentials"
)

// WithMTLS configures mutual TLS with a CA certificate and client key pair.
// serverName may be empty to use the dial target host.
func WithMTLS(caCertFile, clientCertFile, clientKeyFile, serverName string) (DialOption, error) {
	return WithMTLSPinning(caCertFile, clientCertFile, clientKeyFile, serverName, "")
}

// WithMTLSPinning configures mutual TLS and additionally pins the server leaf
// certificate's SHA-256 fingerprint. Both chain verification and pinning are
// enforced: the pin never substitutes for CA validation.
func WithMTLSPinning(caCertFile, clientCertFile, clientKeyFile, serverName, serverCertSHA256 string) (DialOption, error) {
	pool, err := loadCAPool(caCertFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	cfg := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}
	if strings.TrimSpace(serverCertSHA256) != "" {
		expected := normalizePinHex(serverCertSHA256)
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("TLS verification produced no verified certificate chain")
			}
			sum := sha256.Sum256(verifiedChains[0][0].Raw)
			if hex.EncodeToString(sum[:]) != expected {
				return errors.New("server certificate SHA-256 pin mismatch")
			}
			return nil
		}
	}
	return WithTransportCredentials(credentials.NewTLS(cfg)), nil
}

// WithServerTLS verifies the server certificate against caCertFile without
// presenting a client certificate (e.g. for negative doctor checks).
func WithServerTLS(caCertFile, serverName string) (DialOption, error) {
	return WithServerTLSPinning(caCertFile, serverName, "")
}

// WithServerTLSPinning verifies the server CA chain and pins the server leaf
// certificate SHA-256 fingerprint without presenting a client cert.
func WithServerTLSPinning(caCertFile, serverName, serverCertSHA256 string) (DialOption, error) {
	pool, err := loadCAPool(caCertFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(serverCertSHA256) != "" {
		expected := normalizePinHex(serverCertSHA256)
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("TLS verification produced no verified certificate chain")
			}
			sum := sha256.Sum256(verifiedChains[0][0].Raw)
			if hex.EncodeToString(sum[:]) != expected {
				return errors.New("server certificate SHA-256 pin mismatch")
			}
			return nil
		}
	}
	return WithTransportCredentials(credentials.NewTLS(cfg)), nil
}

func loadCAPool(caCertFile string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA certificate %q had no valid PEM blocks", caCertFile)
	}
	return pool, nil
}

func normalizePinHex(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
}

// CertSHA256Hex returns the lowercase hex SHA-256 fingerprint of the first
// PEM certificate's DER bytes (used by operators to configure pins).
func CertSHA256Hex(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("no CERTIFICATE PEM block found")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
