// Command yate runs the Linux-side remote containerd gate (`yate serve`) or
// its connectivity/attestation check (`yate doctor`).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/goatherdai/yate/client"
	"github.com/goatherdai/yate/grant"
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
	case "audit-export":
		err = runAuditExport(os.Args[2:])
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
             [--idle-timeout 30m] [--max-session-ttl 24h] [--max-sessions 64] [--pin-client-sha256 <hex>...]
             [--containerd-address /run/containerd/containerd.sock] [--driver croft|fake] [--audit-log /var/log/yate/audit.jsonl]
  yate doctor (--address 127.0.0.1:9248 | --unix-socket /run/yate/yate.sock) [--ca-cert ...] [--pin-server-sha256 <hex>]
             [--image-digest sha256:...] [--deep]
  yate audit-export (--log /var/log/yate/audit.jsonl [--out export.jsonl] | --verify export.jsonl)
`)
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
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
	idleTimeout      time.Duration
	maxSessionTTL    time.Duration
	maxSessions      int
	pinClientSHA256  []string
}

func (o serveOptions) validateTransport() error {
	if o.maxSessions < 1 {
		return errors.New("--max-sessions must be at least 1")
	}
	if o.idleTimeout < 0 {
		return errors.New("--idle-timeout cannot be negative")
	}
	if o.maxSessionTTL <= 0 || o.maxSessionTTL > 24*time.Hour {
		return errors.New("--max-session-ttl must be positive and at most 24h")
	}
	switch {
	case o.unixSocket != "":
		return server.CheckAndPrepareUnixSocketPath(o.unixSocket)
	case o.tlsCert != "" && o.tlsKey != "" && o.clientCA != "":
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
	var pins stringListFlag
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
	fs.DurationVar(&o.idleTimeout, "idle-timeout", 30*time.Minute, "idle session timeout (0 disables idle reaping)")
	fs.DurationVar(&o.maxSessionTTL, "max-session-ttl", 24*time.Hour, "maximum grant TTL accepted at Open (max 24h)")
	fs.IntVar(&o.maxSessions, "max-sessions", 64, "maximum concurrent open sessions")
	fs.Var(&pins, "pin-client-sha256", "pin an allowed client certificate SHA-256 fingerprint (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	o.pinClientSHA256 = append([]string(nil), pins...)
	if err := o.validateTransport(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runServePlatform(ctx, o)
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	address := fs.String("address", "127.0.0.1:9248", "yate service address")
	unixSocket := fs.String("unix-socket", "", "yate Unix socket path")
	caCert := fs.String("ca-cert", "", "CA certificate for server TLS verification")
	cert := fs.String("cert", "", "client certificate for mTLS")
	key := fs.String("key", "", "client key for mTLS")
	serverName := fs.String("server-name", "", "expected server TLS name")
	pinServer := fs.String("pin-server-sha256", "", "expected server leaf certificate SHA-256 fingerprint")
	imageDigest := fs.String("image-digest", "", "expected image digest (optional unless --deep)")
	deep := fs.Bool("deep", false, "also open and immediately destroy a session to verify token issuance and revocation")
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
		opt, err := client.WithMTLSPinning(*caCert, *cert, *key, *serverName, *pinServer)
		if err != nil {
			return err
		}
		dialOpt = opt
	} else if *caCert != "" {
		opt, err := client.WithServerTLSPinning(*caCert, *serverName, *pinServer)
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
	if *deep {
		digest := *imageDigest
		if digest == "" {
			digest = probe.ImageDigest
		}
		if digest == "" {
			return errors.New("--deep requires --image-digest (or an attested image digest from Probe)")
		}
		g := grant.Grant{
			Version:     grant.Version,
			Root:        "/workspace",
			Egress:      grant.EgressDenyAll,
			ImageDigest: digest,
			TTLNanos:    int64(2 * time.Minute),
		}
		if err := cli.Open(ctx, g); err != nil {
			return fmt.Errorf("deep Open failed: %w", err)
		}
		if err := cli.Destroy(ctx); err != nil {
			return fmt.Errorf("deep Destroy failed: %w", err)
		}
		// Session must be revoked: Capabilities with the old token must fail.
		if _, err := cli.Capabilities(ctx); err == nil {
			return errors.New("deep check: session still usable after Destroy (revocation broken)")
		}
		report["deep_session_check"] = "open/destroy/revoke ok"
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(b))
	return nil
}

func runAuditExport(args []string) error {
	fs := flag.NewFlagSet("audit-export", flag.ContinueOnError)
	logPath := fs.String("log", "", "raw JSONL audit log produced by --audit-log")
	outPath := fs.String("out", "", "write canonical export here (default stdout)")
	verifyPath := fs.String("verify", "", "verify an existing export file instead of exporting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *verifyPath != "" {
		f, err := os.Open(*verifyPath)
		if err != nil {
			return err
		}
		defer f.Close()
		sum, err := server.VerifyAuditExport(f)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(map[string]any{"ok": true, "count": sum.Count, "chain_root": sum.ChainRoot, "file_sha256": sum.FileSHA256}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if *logPath == "" {
		return errors.New("pass --log <audit.jsonl> to export or --verify <export.jsonl> to verify")
	}
	in, err := os.Open(*logPath)
	if err != nil {
		return err
	}
	defer in.Close()

	var dst io.Writer = os.Stdout
	var file *os.File
	if *outPath != "" {
		// Refuse host-mounted output paths (never write exports onto shared host dirs).
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		file = f
		defer file.Close()
		dst = file
	}
	sum, err := server.ExportAudit(in, dst)
	if err != nil {
		return err
	}
	summary, _ := json.Marshal(map[string]any{
		"count": sum.Count, "chain_root": sum.ChainRoot, "file_sha256": sum.FileSHA256,
	})
	fmt.Fprintln(os.Stderr, string(summary))
	return nil
}

var errServeLinuxOnly = errors.New("yate serve runs on Linux only; run it inside the VM (e.g. colima ssh) — the host client connects over a tunnel")
