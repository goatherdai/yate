// Command yate runs the Linux-side remote containerd gate (`yate serve`) or
// its connectivity/attestation check (`yate doctor`).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/goatherdai/yate/client"
	"github.com/goatherdai/yate/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "doctor":
		err = runDoctor(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "yate:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  yate serve (--unix-socket /run/yate/yate.sock | --tls-cert ... --tls-key ... --client-ca ... | --insecure-loopback)
             [--address 127.0.0.1:9248] --image <image> [--image-digest sha256:...]
             [--containerd-address /run/containerd/containerd.sock] [--driver croft|fake] [--audit-log /var/log/yate/audit.jsonl]
  yate doctor (--address 127.0.0.1:9248 | --unix-socket /run/yate/yate.sock) [--ca-cert ...] [--image-digest sha256:...]
`)
}

type serveOptions struct {
	address          string
	unixSocket       string
	image            string
	imageDigest      string
	containerdAddr   string
	namespace        string
	driverKind       string
	insecureLoopback bool
	tlsCert          string
	tlsKey           string
	clientCA         string
	auditLog         string
}

func (o serveOptions) validateTransport() error {
	switch {
	case o.unixSocket != "":
		return server.CheckAndPrepareUnixSocketPath(o.unixSocket)
	case o.tlsCert != "" && o.tlsKey != "" && o.clientCA != "":
		// mTLS configured; still loopback-only listener (reached via SSH tunnel
		// or local clients). No raw socket or public listener.
		return server.CheckListenAddress(o.address)
	case o.insecureLoopback:
		return server.CheckListenAddress(o.address)
	default:
		return errors.New("refusing to start without peer authentication: pass --unix-socket, --tls-cert/--tls-key/--client-ca for mTLS, or --insecure-loopback for local dev only")
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var o serveOptions
	fs.StringVar(&o.address, "address", "127.0.0.1:9248", "loopback TCP address to bind")
	fs.StringVar(&o.unixSocket, "unix-socket", "", "Unix domain socket path (SO_PEERCRED auth)")
	fs.StringVar(&o.image, "image", "", "base image reference (required for croft driver)")
	fs.StringVar(&o.imageDigest, "image-digest", "", "pinned image manifest digest")
	fs.StringVar(&o.containerdAddr, "containerd-address", "/run/containerd/containerd.sock", "VM-local containerd socket")
	fs.StringVar(&o.namespace, "namespace", "yate", "containerd base namespace")
	fs.StringVar(&o.driverKind, "driver", "croft", "session driver: croft or fake (Linux only)")
	fs.BoolVar(&o.insecureLoopback, "insecure-loopback", false, "explicit dev-only plaintext loopback mode")
	fs.StringVar(&o.tlsCert, "tls-cert", "", "mTLS server certificate")
	fs.StringVar(&o.tlsKey, "tls-key", "", "mTLS server private key")
	fs.StringVar(&o.clientCA, "client-ca", "", "CA certificate for verifying client certificates")
	fs.StringVar(&o.auditLog, "audit-log", "", "append-only JSONL effect audit log path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := o.validateTransport(); err != nil {
		return err
	}
	return runServePlatform(o)
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	address := fs.String("address", "127.0.0.1:9248", "yate service address")
	unixSocket := fs.String("unix-socket", "", "yate Unix socket path")
	caCert := fs.String("ca-cert", "", "CA certificate for server TLS verification")
	cert := fs.String("cert", "", "client certificate for mTLS")
	key := fs.String("key", "", "client key for mTLS")
	serverName := fs.String("server-name", "", "expected server TLS name")
	imageDigest := fs.String("image-digest", "", "expected image digest (optional)")
	timeout := fs.Duration("timeout", 10*time.Second, "connectivity timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	target := *address
	if *unixSocket != "" {
		target = "unix://" + *unixSocket
	}
	var dialOpt client.DialOption = client.WithInsecure()
	if *caCert != "" && *cert != "" {
		opt, err := client.WithMTLS(*caCert, *cert, *key, *serverName)
		if err != nil {
			return err
		}
		dialOpt = opt
	} else if *caCert != "" {
		opt, err := client.WithServerTLS(*caCert, *serverName)
		if err != nil {
			return err
		}
		dialOpt = opt
	}
	cli, err := client.Dial(ctx, target, dialOpt)
	if err != nil {
		return err
	}
	defer cli.Close()

	ver, err := cli.Version(ctx)
	if err != nil {
		return fmt.Errorf("Version failed: %w", err)
	}
	probe, err := cli.Probe(ctx, *imageDigest)
	if err != nil {
		return fmt.Errorf("Probe failed: %w", err)
	}
	if probe.EnforcementEvidence != "ContainContained" {
		return fmt.Errorf("unexpected enforcement evidence %q", probe.EnforcementEvidence)
	}
	report := map[string]any{
		"ok":                   true,
		"protocol_version":     ver.ProtocolVersion,
		"service_version":      ver.ServiceVersion,
		"methods":              len(ver.Methods),
		"image_digest":         probe.ImageDigest,
		"daemon_version":       probe.DaemonVersion,
		"enforcement_evidence": probe.EnforcementEvidence,
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(b))
	return nil
}

var errServeLinuxOnly = errors.New("yate serve runs on Linux only; run it inside the VM (e.g. colima ssh) — the host client connects over a tunnel")
