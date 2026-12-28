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

**Phases 0, 1, 2, 3 (yaah side, merged in yaah PR #1145), and Phase 5
yate-local hardening implemented.** Phase 4 (retained `WorldLane` proposal
worlds) is blocked on yaah's lane-neutral proposals RFC.

- **Phase 0:** `grant` schema/hashing and the frozen `proto` gRPC contract with
  its method allowlist (`Rotate` added in Phase 2 as an additive RPC).
- **Phase 1:** in-memory `server` fake, platform-neutral `client`, Linux croft
  driver, and `yate serve` / `yate doctor`.
- **Phase 2 (security):**
  - **Peer authentication:** mTLS (client certificates required and verified
    against `--client-ca`) or Unix domain sockets with `SO_PEERCRED` peer
    binding. Plaintext loopback requires an explicit `--insecure-loopback` dev
    flag, and `CheckListenAddress` refuses non-loopback binds in all modes.
  - **Capability tokens:** 256-bit random tokens bound to `(peer identity,
    session_id, grant_hash)`. Peer identity is the client leaf certificate's
    SHA-256 fingerprint (mTLS) or `uid:<uid>` (Unix socket). `Rotate` issues a
    new token and invalidates the old one immediately. `Destroy`, TTL expiry, or
    revocation kills in-flight exec streams and destroys the container.
  - **Containment (`server/guard_linux.go`):** container file operations run
    through `openat2(RESOLVE_BENEATH)` on `/proc/<pid>/root/<workspace>` inside
    the container's mount namespace. Symlinks or `..` cannot escape the
    workspace root and cannot be raced by guest symlink swaps; a missing
    `openat2` syscall fails closed. Cross-writable-root `Move` handles croft's
    separate bind mounts (`EXDEV` copy+unlink fallback).
  - **OCI lowering (`server/oci.go`):** single-source-of-truth grant →
    `croftadapter.Config` + canonical OCI containment profile, plus
    `VerifyOCISpec` checking read-only rootfs, mounts, namespaces, capabilities,
    seccomp, `NoNewPrivileges` and cgroup limits.
  - **Exec and audit (`server/exec.go`, `server/audit.go`):** stream size caps,
    VM-local FIFO helpers that never live under host-mounted directories
    (`/Users`, `/mnt`, ...), and an append-only JSONL effect log recording grant,
    image, command and state digests without logging capability tokens.

- **Phase 5 hardening:**
  - **Lifecycle limits:** background idle/TTL session sweeper, server-side
    `--max-session-ttl` and `--max-sessions` caps, and `yate doctor --deep`
    open/destroy/revoke probes (`StartSweeper`, `Sweep`).
  - **Certificate pinning:** client server-leaf pin (`WithMTLSPinning` /
    `WithServerTLSPinning` / `doctor --pin-server-sha256`) and server client-cert
    pin allowlist (`--pin-client-sha256`), both on top of CA chain checks.
  - **Signed sealed artifacts:** `Seal` and `DiffSinceBaseline` sign a canonical
    delta digest with a per-session 256-bit MAC key delivered at `Open`;
    `client` verifies digest and HMAC before returning deltas and refuses
    servers that omit a MAC key. Token rotation preserves the session MAC key.
  - **Reproducible audit export:** `yate audit-export` emits canonical,
    sorted, hash-chained JSONL and `--verify` checks every chain link.
  - **Portability:** `.github/workflows/ci.yml` tests Linux, macOS and Windows
    (including Windows client cross-builds). yaah's Windows CI job has also run
    yate-backed session and `apply_out` tests on a real Windows runner. See
    [docs/deployment.md](docs/deployment.md) for topologies and pinning.

`Exec` output is still delivered in one batch from croft's buffered `Exec`
(primitive live FIFO output streaming is future work); the gRPC protocol is
streaming end-to-end. `croft` and `goatherd-runtime` are unchanged.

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

From macOS over an SSH tunnel (no containerd socket on the host). Choose one
peer-authenticated transport inside the VM:

```bash
# Option A: Unix socket with SO_PEERCRED UID binding (VM-local clients):
sudo yate serve --unix-socket /run/yate/yate.sock --driver fake
sudo yate doctor --unix-socket /run/yate/yate.sock

# Option B: mTLS over loopback + SSH tunnel:
sudo yate serve --address 127.0.0.1:19249 \
  --tls-cert /tmp/server.pem --tls-key /tmp/server.key --client-ca /tmp/ca.pem \
  --image docker.io/library/yaah-workspace:latest --image-digest sha256:...
# On the host:
colima ssh -- -L 19249:127.0.0.1:19249 -N &
go run ./cmd/yate doctor --address 127.0.0.1:19249 \
  --ca-cert ca.pem --cert client.pem --key client.key --image-digest sha256:...

# Option C (local dev ONLY): --insecure-loopback on 127.0.0.1 with plaintext
# gRPC. Never forwards the containerd socket, but tokens are not peer-bound
# to a certificate on plaintext TCP:
sudo yate serve --insecure-loopback --address 127.0.0.1:19248 \
  --image docker.io/library/yaah-workspace:latest --image-digest sha256:...
YATE_ENDPOINT=127.0.0.1:19248 YATE_IMAGE_DIGEST=sha256:... \
  go test -tags livehost ./client -run TestLiveHostWorkspace -v
```
