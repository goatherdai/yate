# yaah integration points

Concrete seam map in the `yaah` repo (`github.com/goatherdai/yaah`) for
Phase 3. All paths are relative to the yaah checkout.

## Existing vocabulary and invariants to preserve

- `docs/jails.md:38` — two disjoint axes: `sandbox.Sandbox` (world) and
  `containment.Backend` (paddock). A remote croft substitutes for a paddock;
  it never composes with one.
- `docs/goatherd-parity.md:177` — `local`, `containerd`, and dispatch worlds.
- `docs/lane-neutral-proposals-rfc.md:311` — already proposes `world: remote`
  with an endpoint and credential rather than a containerd socket, plus
  `doctor` checks for connectivity, attestation, and version compatibility.
- `AGENTS.md` — forbids a `gateway/` package; `yate` avoids that collision.

## Config and validation

| Location | Current behavior | Change |
|---|---|---|
| `internal/config/workspace.go` | `BackendContainerd` docs: client must run where daemon runs; remote daemon not supported | Add `remote` / `yate` config stanza (address, credential, image digest, TTL) and docs; keep raw `containerd` policy intact |
| `internal/config/validate.go:396` | Refuses `workspace.backend: containerd` unless `runtime.GOOS == "linux"` | Keep this gate for raw containerd; allow remote/yate backend on any OS with validated endpoint + credential |
| `internal/config/config.go`, `internal/config/home.go` | `ConfigPath` from `$YAAH_HOME` or `$HOME` | No change; yate credentials resolve via `${ENV_VAR}` substitution only |

Draft config syntax (align with `world: remote` in the RFC):

```yaml
agents:
  subagent:
    world: remote
workspace:
  backend: remote
  root: /workspace
  yate:
    address: "127.0.0.1:9248"          # via SSH tunnel into Colima
    credential: ${YATE_TOKEN}           # or mtls cert/key paths
    ca_cert: /path/to/yate-ca.pem
    image: docker.io/library/yaah-workspace:latest
    image_digest: sha256:...
    timeout: 10m
```

## Workspace and substrate seam

| Location | Role |
|---|---|
| `internal/tools/substrate/workspace.go:67` | `Workspace` interface — yate client implements it verbatim (`Local() == false`) |
| `internal/tools/substrate/workspace_sandbox.go:34` | `SandboxWorkspace` — reference implementation and contract tests; yate client mirrors its semantics with symlink-safe path resolution |
| `internal/tools/substrate/workspace_sandbox.go:57` | Lexical `ResolvePath` — remote server must be stricter (`O_NOFOLLOW`/`openat2`) |
| `internal/tools/substrate/workspace_sandbox.go:78` | `ResolveWritePath` skips host harness guard; `apply_out` is the accept seam — preserve |
| `internal/tools/substrate/workspace_probe.go:48` | `OpenContainerdWorkspaceSandbox` via `goatherdsandbox.OpenSandbox("containerd", ...)` — add `OpenRemoteWorkspaceSandbox` sibling |
| `internal/tools/substrate/workspace_probe_test.go:160` | Pins off-Linux refusal for the raw containerd backend — keep; add positive test for remote client on darwin |

## Wiring

| Location | Role |
|---|---|
| `cmd/yaah/wiring_stages.go:238` | Selects `OpenContainerdWorkspaceSandbox` for `BackendContainerd` — extend for remote |
| `cmd/yaah/wiring_stages.go:357`, `:1627` | Isolated-session and dispatch workspace opener wiring |
| `cmd/yaah/acp_client_wiring.go`, `internal/acpclient/` | Unchanged; ACP delegation remains the zero-code-change alternative |
| `internal/dispatch/` | Container proposal lane (`docs/isolated-workspace-testing.md`); can migrate to yate after Phase 3 |

## Authority, approvals, settlement (host side — unchanged)

- `internal/permissionplan/authority.go` — `Authority` (writes, network,
  delta, containment, fallback) compiles into the grant sent to yate.
- `internal/effectpolicy/effectpolicy.go` — sound/conservative `Plan` /
  `Match` model for observed effects; grant validation can reuse it.
- `internal/conflictapi/conflictapi.go` — neutral conflict evidence shared by
  tools and engine.
- `internal/permissions/`, `internal/commandgate/`,
  `internal/supervisionapi/` — ordered tool rules, Bash AST assessment,
  destructive guard; stay on the host.
- `internal/control/` — `control.Msg` approvals; stay on the host.
- `apply_out` / `internal/tools/substrate/grants.go` — accept seam; host
  filters sealed deltas against harness-configuration deny rules.

## Diagnostics

- `internal/worldinfo/worldinfo.go` — add remote-world status strings
  (`remote`, `yate`, attestation/version, failure reasons).
- `internal/doctor/` — `yaah doctor` checks yate connectivity, token validity,
  service version, image digest attestation, and daemon compatibility.

## Testing matrix

1. Host macOS client ↔ in-memory yate fake: full `Workspace` contract and
   approval/settlement flow (`go test` in yaah on darwin).
2. Host macOS yaah ↔ `yate serve` in Colima VM: real containerd, real
   `yaah-workspace` image, approvals and `apply_out` on the host.
3. Threat-model invariants in yate's own test suite (grant widening,
   symlink escape, token revocation, path/FIFO isolation).
