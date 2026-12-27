# Implementation plan

Goal: allow a host yaah agent loop (macOS/Windows) to use a containerd
workspace inside a Linux VM, with no raw containerd socket on the host, while
preserving yaah's authority, approval, and settlement semantics.

## Scoping decisions

- **Repo:** this sibling module (`github.com/goatherdai/yate`), not inside
  `croft` or `goatherd-runtime`. `croft` stays a pure library;
  `goatherd-runtime/sandbox/croft` stays the Linux registry adapter.
- **Yaah integration:** additive config surface (`world: remote` + `yate:`
  stanza). Existing `workspace.backend: containerd` (raw Linux daemon) stays
  Linux-only and unchanged.
- **Dependency style:** Go stdlib + `golang.org/x/net` or `golang.org/x/crypto`
  only if needed for gRPC/mTLS; reuse `internal/jsonrpc` framing from yaah if
  the protocol is JSON-RPC. No new hosted service, no Node.
- **Scope boundary (see next section):** yate is the *transport and authority*
  for a remote containerd world, **not** the implementation of git-lifecycle
  parity. Three-way merge, fork, continue, roll-back-and-continue, checkpoints,
  recover, and work-unit membership are yaah dispatch/world-lifecycle work.

## Dependency on yaah's `WorldLane` and proposal parity RFC

The goal of using containerd layers as fully as git worktrees today —
`three_way`, `fork`, `continue`, rollback-and-continue, named checkpoints,
`recover`, `seed_from`/`base_ref`, typed capability negotiation — is owned by
**yaah**, not by yate. The design of record is
`docs/lane-neutral-proposals-rfc.md` (status: proposed; decision owner: product
owner), with current semantics documented in `docs/goatherd-parity.md`.

Why yate cannot deliver parity on its own: `croft` is a snapshot carrier
(`Create`/`Destroy`/`Capture`/`Apply`/`Changes`/`Diff`), not a VCS, and today's
container lane **destroys the container at seal**, emitting only `GitDelta`
whole-path post-images (`docs/goatherd-parity.md:463-500`). It has no base
images, no retained world, no transcript sink (`dispatch_container.go:382-398`),
and no merge engine. Those are world-lifecycle concerns above the substrate.

| Capability | Worktree today | Containerd today | Owner of the fix |
|---|---|---|---|
| `select`, `apply` (`path_disjoint`), `release`, `discard` | yes | yes (`GitDelta`) | shipped |
| `apply_three_way` | yes (`proposal_merge.go`) | no (`retained.go:2892`, `git_delta.go:83-95`) | yaah RFC Phase 2 |
| `continue`, `fork`, `resume_in_place` | yes (D13) | no (`retained.go:1885-1887`) | yaah RFC Phase 1 |
| Roll-back-and-continue / named checkpoints | weak (single-use max-3 checkpoint, branching out of scope) | misreports host git sandbox (`task_runner.go:325-332`) | yaah RFC Phase 1 (both lanes) |
| `seed_from_source`, `base_ref_seed`, `continue_from`, `recover` | yes | no | yaah RFC Phases 1–2 |
| `work_unit_member` | yes | no (`retained.go:2278-2280`) | yaah RFC Phase 3 |
| Typed `capabilities` / `world_state` / `capability_unavailable` | not shipped | not shipped | yaah RFC Phase 0 |
| `WorldLane` seam (RFC §4.3) | not shipped | not shipped | yaah RFC Phase 0; yate implements it in Phase 4 |
| Syscall-deny evidence | yes when jailed | **never** (`ContainContained`) | permanent difference — do not fake |

**Contract implication for yate:** from Phase 0 onward, the wire protocol must
carry the primitives a retained `WorldLane` (RFC §4.3, §11.1) needs, even
though Phase 1–3 only exercise the straightforward session path:
`CreateFromBasis`, streaming `Exec` with cancellation, file IO, `Capture`/`Apply`
with opaque state tokens, **retained world handles instead of destroy-at-seal**,
`Pause`/`Resume`/`Checkpoint`/`Reclaim`, sealed artifacts with base + post images
(for future three-way merge), a transcript sink, and a capability/attestation
probe. Durable snapshots and sealed artifacts must live **outside** the VM so
proposals survive VM/daemon restarts (RFC §6, §11.1).

**Sequencing coupling:** yaah RFC Phase 0 (capability layer + honest metadata)
→ Phase 1 (retained container world + durable snapshot + transcript →
`continue`/`fork`) → Phase 2 (`three_way`, `base_ref`, `recover`) → Phase 3
(world-agnostic work units) → Phase 4 (third-lane registration), where yate is
registered as `world: remote`. yate's Phases 0–3 can land independently; yate's
Phase 4 waits on yaah's `WorldLane` seam. Enforcement evidence stays
`ContainContained` on both lanes — a yate never claims syscall-deny.

## Proposed layout

```
yate/
├── README.md
├── go.mod                     # module github.com/goatherdai/yate, go 1.26.3+
├── cmd/yate/
│   ├── main.go                # serve / doctor subcommands
│   ├── serve.go               # //go:build linux — owns containerd via croft
│   └── serve_other.go         # //go:build !linux — fails closed
├── grant/                     # pure grant schema, hashing, validation
├── proto/                     # wire types, framing, method allowlist
├── client/                    # platform-neutral Workspace + lifecycle client
├── server/                    # //go:build linux — sessions, guard, OCI lowering, streams
│   ├── guard.go               # grant check + symlink-safe path resolution
│   ├── oci.go                 # grant -> read-only rootfs, mounts, netns, seccomp, limits
│   ├── exec.go                # bidirectional stdio framing <-> VM-local FIFOs
│   └── audit.go               # append-only structured effect log
└── docs/
    ├── glossary.md
    ├── architecture.md
    ├── threat-model.md
    ├── yaah-integration.md
    └── plan.md
```

## Phases

### Phase 0 — Protocol and grant model (pure Go, any OS)

Deliverables:
- `grant`: `Grant` struct (root, writable roots, deny patterns, egress posture
  + hosts, resource limits, image digest, TTL), deterministic hashing,
  validation, `SubsetOf`/conservative comparison built on
  `effectpolicy`-compatible shapes.
- `proto`: method allowlist (session / files / exec / lifecycle), wire types,
  opaque state token + sealed artifact types (base + post images for future
  three-way merge), retained world handle, pause/resume/checkpoint/reclaim and
  capability-probe messages. No containerd or OCI fields.
- Tests: table-driven grant validation, method allowlist rejects any
  containerd-shaped request, golden hash stability, fuzz path normalization.

Exit criteria: `go test ./...` green on darwin and linux; zero containerd
imports outside `server/`.

### Phase 1 — Linux service croft driver + host client (in-memory fake first)

Deliverables:
- `server` behind a `Driver` interface; an in-memory fake implementing the
  full `Workspace` + lifecycle contract for cross-platform client tests.
- `client` implementing yaah's `substrate.Workspace` interface signature
  against `proto`, with streaming `Exec`, bootstrap/apply-out transfer, and
  retained-world handle operations (pause/resume/checkpoint/reclaim).
- `cmd/yate serve --address 127.0.0.1:...` with a local loopback listener and
  an explicit "no raw daemon exposure" startup check.
- Tests: client↔fake round trip for every `Workspace` method; streaming stdio
  with cancellation; bootstrap tar and sealed delta round trip.

Exit criteria: a standalone client can drive the fake server end-to-end on
macOS; a Linux host can drive a real croft sandbox via `yate serve` against
the Colima containerd daemon and the `yaah-workspace` image.

### Phase 2 — Authentication, grant enforcement, containment

Deliverables:
- mTLS or SSH-tunnel peer auth; 256-bit session capability tokens bound to
  peer identity + `grant_hash` + `session_id`, TTL/rotation/revocation.
- `server/guard.go`: symlink-safe path resolution (`openat2`/`O_NOFOLLOW`),
  write-root and deny-pattern enforcement, egress posture checks.
- `server/oci.go`: grant → OCI spec (read-only rootfs, granted mounts,
  netns/broker proxy, seccomp, cgroup limits). Never accepts client spec.
- `server/exec.go`: FIFO termination inside the VM; no host-visible paths.
- `server/audit.go`: structured effect log with grant/image/command/state
  digests.
- Tests: full `docs/threat-model.md` invariant suite, including symlink
  escape, grant widening, token revocation, stream size caps.

Exit criteria: all threat-model invariants pass; no host-visible FIFO path or
host-home mount required.

### Phase 3 — yaah integration

Deliverables (in the yaah repo; see [yaah-integration.md](yaah-integration.md)):
- Config: `world: remote` + `yate:` endpoint/credential stanza; `doctor`
  connectivity, attestation, version checks.
- Wiring: `cmd/yaah/wiring_stages.go` selects the yate client as an alternate
  `Workspace` opener for remote worlds; dispatch container lane can follow.
- Host-side grant compiler from `permissionplan.Authority` +
  `effectpolicy.Plan`; host retains `permissions`, `commandgate`, approvals,
  and `apply_out` guards unchanged.
- Update `worldinfo` status vocabulary and `workspace_probe_test.go`
  invariants (raw containerd stays Linux-only; remote client allowed off-Linux).
- Tests: integration test with fake yate server on macOS; live test inside
  Colima VM against real containerd.

Exit criteria: host yaah on macOS runs a session whose tools execute in a
containerd container inside Colima, with approvals and `apply_out` enforced
on the host and no containerd socket on the host. This is the *session*
substrate path; retained proposal worlds wait on Phase 4 + yaah's RFC.

### Phase 4 — Retained proposal worlds (`world: remote` lane, RFC-coupled)

Blocked on yaah RFC Phases 0–3 landing the `WorldLane` seam and capability
view. Deliverables:
- Implement `WorldLane` for `world: remote` using yate's client + proto:
  `Provision`, `Seal` (artifact **plus retained world handle**, never
  destroy-at-seal), `Capabilities`, `Resume`, `Reclaim`, `Settlement`.
- Durable snapshot export/import outside the VM (survives VM/daemon restart),
  transcript sink, sealed artifact with base + post images, pause/resume and
  checkpoint primitives, TTL/count caps and orphan sweeper reconciling
  proposal registry ↔ container leases.
- Typed `capability_unavailable` with honest `world_state`
  (`active`/`paused`/`snapshotted`/`reclaimed`) and `ContainContained`
  enforcement evidence; no syscall-deny claims.

Exit criteria: a remote-world proposal supports `continue`, `fork`,
`base_ref`, `recover`, and (with yaah RFC Phase 2) `three_way`, with
consume-once settlement and basis fidelity; a dead paused task degrades to
`snapshotted` and only drops `resume_in_place`.

### Phase 5 — Hardening and portability

Deliverables:
- Session TTL / idle sweeper, max session caps, bounded streams, graceful
  degradation and `doctor` diagnostics.
- mTLS certificate pinning, signed sealed artifacts, reproducible audit export.
- Windows host client validation (no Linux syscalls in `client/` or `proto/`),
  demonstrating the remote lane needs no croft client on the host.
- Optional VM pool / remote endpoint docs for multi-machine use (RFC §11.1).

## Open questions

1. **Wire format:** JSON-RPC over `internal/jsonrpc` framing (few deps,
   easier audit) vs. gRPC (streaming/batching built-in). Streaming `Exec`
   and tar bootstrap favor gRPC; decide in Phase 0 before freezing `proto`.
2. **Grant authority source:** compile from `permissionplan.Authority`
   directly, or define a yate-neutral grant schema that yaah maps onto?
   Favor neutral schema + yaah adapter to keep the repo reusable.
3. **Host worktree access:** mount a single worktree directory rw into the
   VM vs. no mount + protocol transfer (`Bootstrap`/`Seal`). No-mount is
   stronger isolation; measure latency on virtiofs first.
4. **Attestation:** how strongly should the host verify the yate service and
   image digest (pinned cert + image digest vs. TPM/VM measurement)?
5. **Naming in yaah config:** `workspace.backend: yate` vs. `world: remote`
   with a `yate:` stanza. `docs/lane-neutral-proposals-rfc.md:311` already
   uses `world: remote`, so prefer that.

## Success criteria

- Host yaah never receives or opens a containerd socket.
- Every remote operation is bounded by an immutable, hashed, short-lived
  session grant.
- All `docs/threat-model.md` invariants have automated tests.
- No changes required to `croft` or `goatherd-runtime/sandbox/croft`.
- Zero new direct dependencies beyond the Go standard library unless Phase 0
  selects gRPC.
- Once yaah's `WorldLane` (RFC §4.3) lands, yate registers as a peer `world:
  remote` lane and inherits `continue`, `fork`, `three_way`, rollback/checkpoint,
  and `recover` parity rather than implementing them as yate-specific features.
- Enforcement evidence is honestly `ContainContained`; a yate never claims
  syscall-deny parity with a host paddock.
