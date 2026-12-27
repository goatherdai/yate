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
  yate serve --address 127.0.0.1:9248 --image <image> [--image-digest sha256:...] [--containerd-address /run/containerd/containerd.sock] [--driver croft|fake]
  yate doctor --address 127.0.0.1:9248 [--image-digest sha256:...]
`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	address := fs.String("address", "127.0.0.1:9248", "loopback TCP address to bind")
	image := fs.String("image", "", "base image reference (required for croft driver)")
	imageDigest := fs.String("image-digest", "", "pinned image manifest digest")
	containerdAddress := fs.String("containerd-address", "/run/containerd/containerd.sock", "VM-local containerd socket")
	namespace := fs.String("namespace", "yate", "containerd namespace")
	driverKind := fs.String("driver", "croft", "session driver: croft or fake (Linux only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := server.CheckListenAddress(*address); err != nil {
		return err
	}
	return runServePlatform(*address, *driverKind, *image, *imageDigest, *containerdAddress, *namespace)
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	address := fs.String("address", "127.0.0.1:9248", "yate service address")
	imageDigest := fs.String("image-digest", "", "expected image digest (optional)")
	timeout := fs.Duration("timeout", 10*time.Second, "connectivity timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	cli, err := client.Dial(ctx, *address, client.WithInsecure())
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
