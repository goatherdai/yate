# yate

*yate* — the northern English / Scots form of Old English *geat*, "gate" — is
the capability gate into a remote **croft**: a containerd workspace substrate
running in a Linux VM while the agent loop stays on the host (macOS or Windows).

The host agent never holds the containerd socket. It holds a short-lived,
session-scoped capability to a narrow `Workspace` service inside the VM. The
service owns containerd, enforces the grant, streams tool I/O, and returns
sealed deltas; the host keeps its own permission rules, approvals, and
settlement policy.

```
┌─────────────────────────────────┐
│ host (darwin / windows)         │
│   yaah agent loop, tools, MCP   │   policy decision point
│   yate client (Workspace impl)  │
└──────────────┬──────────────────┘
               │ authenticated, capability-scoped Workspace RPC
               │ (SSH tunnel or mTLS; no containerd socket)
┌──────────────▼──────────────────┐
│ Linux VM: yate serve            │   policy enforcement point
│   grant check · path guard      │
│   OCI spec · exec streaming     │
│   diff · capture · audit        │
└──────────────┬──────────────────┘
               │ containerd gRPC (VM loopback only)
┌──────────────▼──────────────────┐
│ containerd + runc + overlayfs   │
│   croft world per session       │
└─────────────────────────────────┘
```

## Why

yaah's `workspace.backend: containerd` is deliberately Linux-only
(`internal/config/validate.go:396`, `internal/config/workspace.go`). On a Mac,
the only containerd daemon is inside a Linux VM such as Colima, and forwarding
its socket to the host is root-equivalent: any host process holding
`~/.colima/default/containerd.sock` can create privileged containers and reach
whatever the VM mounts from the host.

`yate` makes a remote containerd world a first-class, *safe* substrate by
attenuating that authority into a `Workspace` contract under an explicit grant,
rather than extending the daemon socket to the host. It follows the design
sketched in `docs/lane-neutral-proposals-rfc.md:311`: *"Config would select
`world: remote` with an endpoint and credential rather than a containerd
socket, and doctor would check connectivity, attestation and version
compatibility."*

## Vocabulary

| Term | Axis | Meaning |
|---|---|---|
| **paddock** / jail | authority | Per-process syscall-deny confinement on the host (Landlock, Seatbelt, WinACL); `containment: paddock` fails closed |
| **world** | substrate | Where work happens: git worktree, local containerd, or remote container |
| **croft** | substrate | The containerd world: namespaces, cgroups, netns, overlayfs snapshots |
| **yate** | control plane | The authenticated passage into a remote croft — enforces the grant and exposes only `Workspace` operations |
| **grant** | authority | Immutable, hashed per-session declaration of root, writable roots, egress, limits, image digest, TTL |

A yate is **not** a paddock and **not** a world: it is the gatekeeper that
decides which `Workspace` operations may reach a croft. See
[docs/glossary.md](docs/glossary.md).

## Relationship to existing repos

- [`croft`](../croft) — pure Go client library for containerd (OCI spec, exec,
  seccomp, staging, diff/state). Unchanged; stays a library.
- [`goatherd-runtime`](../goatherd-runtime) — `sandbox.Sandbox` registry seam
  and `sandbox/croft` Linux adapter. Unchanged; the service runs on Linux and
  uses the existing registry.
- [`yaah`](../yaah) — agent loop, `substrate.Workspace` contract, authority
  model (`permissionplan`, `effectpolicy`, `permissions`, `commandgate`),
  config, approvals, `apply_out` settlement. yate implements an alternate
  transport for yaah's workspace, not a new agent.

## Status

**Phases 0 and 1 implemented.** Phase 0 (`grant` schema/hashing and the frozen
`proto` gRPC contract with its method allowlist) and Phase 1 (the in-memory
`server` fake, the platform-neutral `client`, the Linux croft driver, and the
`yate serve` / `yate doctor` commands) are in place.

Authentication, mTLS, capability-token hardening, and `openat2` symlink guards
are Phase 2 work — the Phase 1 server currently binds plaintext gRPC on loopback
only (`CheckListenAddress` refuses non-loopback binds, and `yate serve` fails
closed off Linux). `croft` and `goatherd-runtime` are unchanged.

Start with [docs/architecture.md](docs/architecture.md),
[docs/threat-model.md](docs/threat-model.md), and [docs/plan.md](docs/plan.md).

## Development

```bash
go test ./...
go vet ./...
```

`grant`, `proto`, `client`, and the fake-backed `server` tests run on any OS.

### Live tests in Colima (containerd runtime)

Shaped workspaces require an image with util-linux `setpriv` (busybox `setpriv`
in alpine lacks `--bounding-set`, and croft's capability-drop preflight refuses
it). yaah's `yaah-workspace` recipe (`golang:bookworm` + `ripgrep`) works:

```bash
# Build once in Colima and import into a yate namespace.
colima ssh -- sh -c '
  sudo nerdctl build -t docker.io/library/yaah-workspace:latest .
'
colima ssh -- sh -c '
  sudo ctr -n default images export /tmp/ws.tar docker.io/library/yaah-workspace:latest &&
  sudo ctr -n yate images import /tmp/ws.tar
'
```

In-VM driver test (`server/croft_live_test.go`):

```bash
GOOS=linux GOARCH=arm64 go test -tags livecroft -c -o server-live.test ./server
# Copy server-live.test into the VM, then run as root:
sudo YATE_LIVE_DIGEST=sha256:... /tmp/server-live.test -test.run TestCroftLiveWorkspace -v
```

From macOS over an SSH tunnel (no containerd socket on the host):

```bash
# Inside the VM:
sudo yate serve --address 127.0.0.1:19248 \
  --image docker.io/library/yaah-workspace:latest --image-digest sha256:...
# On the host:
colima ssh -- -L 19248:127.0.0.1:19248 -N &
go run ./cmd/yate doctor --address 127.0.0.1:19248 --image-digest sha256:...
YATE_ENDPOINT=127.0.0.1:19248 YATE_IMAGE_DIGEST=sha256:... \
  go test -tags livehost ./client -run TestLiveHostWorkspace -v
```
