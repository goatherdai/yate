package client

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"google.golang.org/grpc/credentials"
)

// WithServerTLS verifies the server certificate against caCertFile without
// presenting a client certificate (e.g. for negative doctor checks).
func WithServerTLS(caCertFile, serverName string) (DialOption, error) {
	caPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA certificate %q had no valid PEM blocks", caCertFile)
	}
	return WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12,
	})), nil
}

// WithMTLS configures mutual TLS with a CA certificate and client key pair.
// serverName may be empty to use the dial target host.
func WithMTLS(caCertFile, clientCertFile, clientKeyFile, serverName string) (DialOption, error) {
	caPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA certificate %q had no valid PEM blocks", caCertFile)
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
	return WithTransportCredentials(credentials.NewTLS(cfg)), nil
}
