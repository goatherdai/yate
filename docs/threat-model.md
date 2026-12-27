# Threat model

## Assets

- **Host secrets** — `~/.ssh`, `~/.yaah/config.yaml` (provider keys), OS
  keychain access, source repos, credentials in environment.
- **Host file integrity** — working tree, `.git`, `.agents/`, `.yaah/`.
- **VM daemon authority** — root-equivalent control of containerd and the
  OCI runtime inside the Linux VM.
- **Session grant integrity** — the declared writable roots, egress posture,
  and settlement policy.

## Adversaries

1. **Compromised host process running as the developer** (malicious MCP
   server, injected dependency, hostile tool output) that can reach the host
   yate client or its config.
2. **Model-driven prompt injection** steering tool arguments, bash commands,
   or config values within one session.
3. **Malicious or confused guest workload** inside the container trying to
   escape its workspace root or reach mounted host paths.
4. **Network attacker** on the host↔VM channel.

## Attack paths and mitigations

| Attack path | Mitigation |
|---|---|
| Reach raw containerd socket from the host and create a privileged container mounting host home | Host holds **no** containerd socket; yate speaks only the closed `Workspace` protocol over an authenticated tunnel. VM does not mount `$HOME` rw by default. |
| Widen a grant mid-session (add writable roots, switch egress to `allow_all`, change image) | Grant is immutable and hashed at `Open`; every RPC checks `grant_hash`; capability token is bound to that hash and short-lived. |
| Replay or steal a capability token from another host process | Token bound to peer credential / client cert + `session_id`; mTLS or SSH tunnel with peer uid check; short TTL; rotate; revoke on `Destroy`. |
| Symlink escape inside the workspace (`ln -s /etc/passwd ...` then write) | Server-side symlink-safe resolution (`openat2`/`O_NOFOLLOW`), stricter than yaah's lexical `SandboxWorkspace.ResolvePath`. |
| Write to host harness state (`.yaah/config.yaml`, `.agents/`, roles, skills, plans) via yate | Yate has no direct host write path; only sealed deltas reach the host, filtered by `apply_out` guards and approval on the host. |
| Shell out of the workspace grant via bind mounts or privileged OCI spec | OCI spec is constructed by yate from the grant only (read-only rootfs, explicit writable mounts, seccomp, cgroup limits, unshared netns); no client-supplied spec fields. |
| FIFO injection / host-visible named pipe hijack | Exec stdio is streamed over the authenticated channel; FIFOs live inside the VM and are never host-visible. |
| Config/env injection pointing `yate.address` at an attacker endpoint | `address` and credential are treated as privileged config; `${ENV_VAR}` substitution only from host-controlled env; mTLS pinning + version/image attestation in `yate doctor`. |
| Resource exhaustion (many containers, huge streams) | Per-session TTL, idle timeout, max sessions, stream size limits, cgroup CPU/mem/pids from the grant. |
| Container/runc/kernel escape into the VM | Residual risk inherent to containerd. Reduced impact by not mounting host `$HOME` rw, running minimal guest services, keeping host secrets out of the VM, and treating the VM as a disposable boundary. |

## Residual risk

- A compromised host yaah still holds **that session's** capability: it can
  do everything the grant allows inside that workspace (within declared
  writable roots and egress). Attenuation bounds the blast radius; it does
  not make a compromised host harmless.
- A runc/overlayfs/kernel vulnerability in the VM can still compromise the
  VM. With no rw host-home mount and no forwarded daemon socket, that does
  not by itself grant access to host secrets.
- Side channels (timing, resource usage) across the host↔VM boundary are not
  mitigated by this design.

## Invariants to test

- A client cannot open a session with a broader grant than the signed one.
- A client cannot reach a path outside the grant root via symlinks or `..`.
- Revoked tokens fail every subsequent RPC within one round trip.
- `apply_out` on the host refuses harness paths even when the sealed delta
  contains them.
- The yate service exposes no endpoint accepting an OCI spec or containerd
  namespace.
