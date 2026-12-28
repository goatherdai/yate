# Deployment, pinning, and multi-machine topologies

`yate serve` is a Linux-only service that runs **inside** the VM that owns the
containerd daemon (for example Colima with `--runtime containerd`). The host
agent loop (macOS, Windows, or Linux) runs `yate/client` and holds **no
containerd socket**.

## Topology 1: Colima + SSH tunnel + mTLS (recommended local dev)

```
host macOS/Windows yaah
  └─ yate client (mTLS client cert + pinned server cert)
       └─ 127.0.0.1:19249  ── SSH port-forward (colima ssh -L) ──►
                                       127.0.0.1:19249 yate serve (in Colima)
                                                          └─ /run/containerd/containerd.sock
```

### 1. Prepare a shaped workspace image in containerd

croft's shaped-workspace init requires util-linux `setpriv` (busybox `setpriv`
in alpine lacks `--bounding-set`, so croft's capability-drop preflight fails).
Build yaah's `yaah-workspace` image (`golang:bookworm` + `ripgrep`):

```dockerfile
FROM docker.io/library/golang:bookworm
RUN apt-get update && apt-get install -y --no-install-recommends ripgrep \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s /usr/local/go/bin/go /usr/local/bin/go \
    && ln -s /usr/local/go/bin/gofmt /usr/local/bin/gofmt
```

Build with `nerdctl build -t docker.io/library/yaah-workspace:latest .` inside
Colima and make sure the image is present and unpacked in the containerd
namespace you pass to `yate serve` (default `--namespace yate`):

```bash
# Export from default namespace and import (unpacks by default) into yate:
sudo ctr -n default images export /tmp/ws.tar docker.io/library/yaah-workspace:latest
sudo ctr -n yate images import /tmp/ws.tar
sudo ctr -n yate images ls name==docker.io/library/yaah-workspace:latest   # copy DIGEST
```

### 2. Start `yate serve` inside the VM

The service binds loopback TCP only (`CheckListenAddress` refuses non-loopback
binds in every mode). Plaintext TCP requires explicit `--insecure-loopback`;
otherwise use mTLS or a Unix socket.

```bash
sudo yate serve --address 127.0.0.1:19249 \
  --tls-cert /etc/yate/server.pem --tls-key /etc/yate/server.key \
  --client-ca /etc/yate/ca.pem \
  --image docker.io/library/yaah-workspace:latest \
  --image-digest sha256:<manifest-digest> \
  --idle-timeout 30m --max-session-ttl 24h --max-sessions 64 \
  --audit-log /var/log/yate/audit.jsonl
```

Open the host tunnel and verify from the host:

```bash
colima ssh -- -L 19249:127.0.0.1:19249 -N &

# Compute the server's leaf certificate SHA-256 pin (DER bytes, not PEM text):
openssl x509 -in server.pem -outform DER | shasum -a 256

go run ./cmd/yate doctor --address 127.0.0.1:19249 \
  --ca-cert ca.pem --cert client.pem --key client.key \
  --pin-server-sha256 <hex-fingerprint> \
  --image-digest sha256:<manifest-digest> --deep
```

`--deep` additionally opens a minimal read-only session, destroys it, and
verifies the old capability token no longer authorizes RPCs (end-to-end token
issuance and revocation check, without provisioning a container).

## Topology 2: Unix domain socket with `SO_PEERCRED` (VM-local clients)

```bash
sudo yate serve --unix-socket /run/yate/yate.sock \
  --image docker.io/library/yaah-workspace:latest --image-digest sha256:...
sudo yate doctor --unix-socket /run/yate/yate.sock --image-digest sha256:...
```

Tokens are bound to `uid:<uid>` from Linux `SO_PEERCRED` plus `session_id` and
`grant_hash`. No certificate files or TLS configuration are required.

## Certificate pinning

Both directions are supported in addition to (never instead of) CA chain
validation:

- **Server pinning allowed client certificates:** pass one or more
  `--pin-client-sha256 <hex>` flags to `yate serve` (via `server.PinClientCerts`).
  Only clients whose leaf certificate SHA-256 fingerprint is in the allowlist
  may complete the TLS handshake — a second cert signed by the same CA cannot
  impersonate the pinned host. Compute a client cert pin with:

  ```bash
  openssl x509 -in client.pem -outform DER | shasum -a 256
  ```

- **Client pinning server certificate:** `client.WithMTLSPinning(...,
  serverCertSHA256)` (or `yate doctor --pin-server-sha256`) pins the leaf
  fingerprint via `VerifyPeerCertificate` after standard CA/hostname checks.

TLS deliberately sends generic `bad_certificate` alerts to peers that fail a
pin check (callback error strings are not sent over the network).

## Capability tokens, rotation and session lifecycle limits

- Tokens are 256-bit random values bound to `(peer identity, session_id,
  grant_hash)`. `Rotate` returns a fresh token and invalidates the old one
  immediately.
- `Destroy` revokes the token, kills the session's in-flight exec streams, and
  destroys the container. TTL expiry and idle expiry do the same and trigger
  container teardown.
- Idle sweeper (`StartSweeper` in `yate serve`) reaps sessions with no
  authenticated RPC within `--idle-timeout` and any session past its grant TTL.
  Unauthenticated traffic does **not** refresh idle liveness.
- Sealed artifacts returned by `Seal` and `DiffSinceBaseline` carry a
  `sha256` content digest and an HMAC-SHA256 signature under a per-session
  256-bit MAC key exchanged in `OpenResponse` over the authenticated channel.
  `client.Seal`, `client.DiffSinceBaseline` and `client.VerifySealedDelta`
  verify both digest and signature before a host `apply_out` ever sees a
  delta; verification fails closed if the server did not issue a MAC key.
  Token rotation does not change the session MAC key.

## Audit export and verification

`--audit-log` writes append-only JSONL records (mode `0600`) containing grant,
image, command and state SHA-256 digests — never tokens or command bodies.

```bash
# Canonical, sorted, hash-chained export (byte-for-byte reproducible):
yate audit-export --log /var/log/yate/audit.jsonl --out /var/log/yate/export.jsonl
# stderr prints {"count":...,"chain_root":"...","file_sha256":"..."}

# Verify chain integrity (detects any edit, drop, duplicate or reorder):
yate audit-export --verify /var/log/yate/export.jsonl
```

Malformed input lines fail the export closed rather than being skipped.

## Multi-machine and VM-pool notes (RFC §11.1)

- **Loopback-only binding is deliberate:** yate never listens on a VM's public
  interface. For a remote VM host, reach it with an SSH tunnel or a tunnel
  appliance forwarding to VM loopback, with mTLS + client pin allowlist on top.
  A small per-VM SSH tunnel bastion is sufficient and avoids exposing any TCP
  listener on yate at all.
- **Bounded pools:** allocate sessions from a bounded pool of Linux VMs
  (or use `--max-sessions` per VM to cap concurrent containers per VM). Session
  grants already carry cgroup CPU/memory/pids limits and stream size caps.
  Because yate refuses cross-grant token sharing, one client pool endpoint per
  tenant or per trust domain is simplest.
- **Isolation of secrets:** do not mount the host's `$HOME` into the VM rw and
  never forward `/run/containerd/containerd.sock` onto the host. The yate
  service checks that FIFO and write-staging directories never live under
  host-mounted paths (`/Users`, `/mnt`, `/Volumes`, `/host`) and removes them
  on session destroy.
- **Scope boundary (Phase 4):** durable retained-world snapshots and
  WorldLane-level snapshot export outside the VM belong to the Phase 4
  retained-proposal-world lane (yaah `WorldLane` RFC), not to yate Phase 5
  transport/session hardening.
