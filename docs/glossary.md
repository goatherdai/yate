# Glossary

Terms here are chosen to compose with, not collide with, yaah's existing
vocabulary (`docs/jails.md` §1 in the yaah repo).

## Inherited from yaah

- **World** — the substrate axis: where a dispatch does its work (a git
  worktree, a local containerd sandbox, or a remote container). Implemented
  behind `goatherdsandbox.Sandbox` and `substrate.Workspace`.
- **Paddock / jail** — the authority axis: a per-process confinement mechanism
  that lowers a spec into kernel rules, probes them, then launches a child
  (`goatherd-runtime/sandbox/containment.Backend`). `containment: paddock`
  fails closed when no backend is available. Distinct from a world.
- **Grants** — declared writable roots relative to the world root, plus egress
  posture. Enforced by the jail on the host lane or by workspace masking on
  the container lane.
- **Egress** — network posture: `allow_all`, `deny_all`, `broker`.
- **Croft** — a *world* built on containerd (namespaces, cgroups, netns,
  overlayfs snapshots); replaces rather than composes with a paddock.
- **Settlement / apply_out** — the accept seam that lets a sealed change set
  land on the parent/host tree after policy checks and approval.

## Introduced by yate

- **Yate** — the capability gate into a remote croft. A Linux-side service
  that owns the containerd socket, authenticates the host client, enforces a
  session grant, and exposes only the `Workspace` + lifecycle contract. From
  northern English *yate* (Old English *geat*, "gate").
- **Grant** (yate sense) — the immutable, hashed per-session authority
  compiled by the host and presented at session open: workspace root,
  writable roots, deny patterns, network posture and host allowlist, resource
  limits, pinned image digest, TTL. Never broadened after issue.
- **Capability token** — short-lived, session-bound credential carried on
  every RPC; maps to one grant and one container lifetime. Revocation kills
  the container and its exec streams.
- **Remote world** — the substrate selected by `world: remote` in yaah config;
  backed by a yate endpoint and credential rather than a raw containerd
  socket.
- **Sealed delta** — the diff/manifest returned by the yate at settle time,
  digest-bound to the captured state and signed/authenticated with the
  session key so the host can verify integrity before `apply_out`.
- **Opaque state token** — yate's remote analogue of `WorkspaceState`: an
  identifier + digest for the captured snapshot, without exposing croft's
  internal snapshot keys to the host.

## Name choices deliberately avoided

- **Paddock** — already means host syscall-deny jail in yaah; overloading it
  would blur the authority and substrate axes.
- **Gateway** — explicitly ruled out as a package name by `AGENTS.md`
  ("Don't add a `web/` or `gateway/` package").
- **Gate** — collides with `internal/commandgate` and is too generic.
