# Architecture

## Principles

1. **The host never holds a containerd socket.** Raw containerd gRPC is
   root-equivalent in the VM and has no notion of yaah's authority model.
2. **Policy decision and enforcement are split.** The host decides (permissions,
   approvals, effect policy, settlement); the yate enforces (grant checks, OCI
   containment, path safety, stream isolation). Neither side trusts the other
   to do both.
3. **The protocol is the `Workspace` contract, plus explicit lifecycle.** No
   RPC accepts an OCI spec, image reference, namespace, or containerd option.
4. **Short-lived, capability-scoped identity.** Every RPC is bound to one
   session grant; revocation is immediate and total.
5. **No shared host filesystem by default.** Exec stdio is streamed, not
   routed through host-visible FIFOs; the VM mounts only the specific worktree
   directory (or none at all, using protocol copy-in/copy-out).

## Components

### Host side (platform-neutral Go)

- **`yate/client`** — implements yaah's `substrate.Workspace` interface
  (`ResolvePath`, `ResolveWritePath`, `WorkDir`, `Join`, `Local`, `Shell`,
  `ReadFile`, `WriteFile`, `Append`, `ReadRange`, `Stat`, `Lstat`, `ReadDir`,
  `Remove`, `RemoveAll`, `MkdirAll`, `Move`, `Copy`, `Exec`) plus lifecycle
  methods (`Open`, `Probe`, `Create`, `Bootstrap`, `Capture`,
  `DiffSinceBaseline`, `ApplyOut`, `Destroy`). `Local()` returns false.
- **Grant compiler** — uses yaah's `permissionplan.Authority` and
  `effectpolicy.Plan` to produce the immutable `Grant` sent at session open.
- **Transport** — SSH port-forward (`colima ssh -L`) or mTLS; no daemon socket
  exposed on the host.

### Linux side (`yate serve`, `//go:build linux`)

- **Session manager** — authenticates the client, issues/revokes capability
  tokens, maps `session_id` → `Grant` → croft `Sandbox`, enforces TTL and
  idle caps.
- **Grant guard** — checks every request against the grant's root, writable
  roots, deny patterns, egress posture, and limits. Path resolution is
  symlink-safe (`openat2` / `O_NOFOLLOW`-style), stricter than yaah's current
  lexical `SandboxWorkspace.ResolvePath`.
- **Croft driver** — imports `goatherd-runtime/sandbox/croft` via
  `goatherdsandbox.OpenSandbox("containerd", ...)`; owns image contract probe,
  `Create`, bootstrap copy-in, `Capture`, `DiffSinceBaseline`, `Destroy`.
- **OCI lowering** — read-only rootfs, bind-mount only granted writable roots,
  unshared netns for `deny_all` / netns-local proxy for `broker`, seccomp and
  cgroup limits derived from the grant. Never composes with a host paddock.
- **Exec streamer** — bidirectional stdio frames; FIFOs live entirely inside
  the VM and are never visible on the host.
- **Settlement/audit** — returns digest-bound sealed deltas and opaque state
  tokens; writes structured `effectpolicy.Effect` observations to an
  append-only audit log keyed by `(grant_hash, image_digest, command_hash,
  state_digest)`.

## Wire protocol

Use yaah's existing `internal/jsonrpc` framing or a small gRPC service;
either way the surface is deliberately closed:

| Group | Operations | Notes |
|---|---|---|
| Session | `Open(grant)`, `Probe(image)`, `Create`, `Destroy` | `Open` returns a capability token + protocol version + image digest attestation |
| Files | `ReadFile`, `WriteFile`, `Append`, `ReadRange`, `Stat`, `Lstat`, `ReadDir`, `Remove`, `RemoveAll`, `MkdirAll`, `Move`, `Copy` | Paths validated server-side against grant root |
| Process | `Exec(req)` streaming stdin/stdout/stderr | No raw shell override; `Shell()` fixed to `(sh, -c)` |
| Lifecycle | `Bootstrap(tar)`, `Capture`, `DiffSinceBaseline`, `ApplyOut` preview, `Seal` | `Capture` returns opaque state token + digest; `Seal` returns signed delta |

Explicitly **absent**: `CreateContainer`, `SetNamespace`, `PullImage`,
`SetFifoDir`, `Mount`, `ExecOCI`, or any passthrough to containerd.

## Trust boundaries and authentication

```
host yaah (untrusted-ish) ──► yate serve (enforcement point) ──► containerd
```

- yate serves on VM loopback only. Reach it through an SSH tunnel from the
  host, or mTLS with a client certificate issued per session.
- Capability token: random 256-bit, bound to `(host uid/pid or client cert,
  session_id, grant_hash)`, short TTL, rotated on long sessions, invalidated
  on `Destroy` or connection close.
- Every RPC includes `session_id` + token; the guard re-checks the grant hash
  so a host cannot swap a broader grant mid-session.
- `yate doctor` checks connectivity, attestation (service version + image
  digest + daemon version), and grant compatibility before the first tool call.

## Settlement and the accept seam

Yaah's `SandboxWorkspace.ResolveWritePath` intentionally skips host harness
guards (`workspace_sandbox.go:78`); `apply_out` is the accept seam that
refuses writes to `.yaah/`, `.agents/`, roles, skills, and plans. Preserve
that split:

1. Host requests `DiffSinceBaseline`; yate returns a sealed delta with digest
   and session signature.
2. Host runs `apply_out` dry-run and its harness-configuration guards, asks
   for approval per `control.Msg`.
3. Only approved paths are applied to the host worktree. A yate cannot write
   to the host directly; a compromised host cannot bypass its own approval
   logic by asking yate for more authority (the grant does not allow it).

## Deployment topology

- Local dev: Colima with `--runtime containerd`, no raw socket forwarded to
  the host (or socket restricted to the VM loopback), worktree mounted rw at
  a single path or transferred via `Bootstrap`/`Seal`.
- Conceptually extensible to a small VM pool (one VM per session or a bounded
  pool), with sealed artifacts and retained snapshots stored outside the VM
  so a VM restart leaves proposals settleable (see
  `docs/lane-neutral-proposals-rfc.md` §11 in yaah).

## Non-goals

- No hosted service, no multi-tenancy, no account system.
- No replacement for `croft` or `goatherd-runtime/sandbox/croft`.
- No direct containerd passthrough on any platform.
- No composition of a yate container boundary with a host paddock.
