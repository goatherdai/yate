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

**Design phase.** No code yet. Start with [docs/architecture.md](docs/architecture.md),
[docs/threat-model.md](docs/threat-model.md), and [docs/plan.md](docs/plan.md).
