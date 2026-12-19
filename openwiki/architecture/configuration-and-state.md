---
type: architecture
title: Configuration and state
description: Where Outpost keeps configuration, keys, vault, audit log, TOFU pins, and in-memory runtime state, and what survives reload versus restart.
tags: [architecture, configuration, state, persistence, reload]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-1bafc7f6eefa556149fdde20
    resource: repo://internal/audit/doc.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-681b2e78a46858a949d2b5c2
    resource: repo://internal/config/doc.go
  - id: openwiki-source-7c3968e1531f194a875dfbfe
    resource: repo://internal/config/types.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-a0af64aa69977ee60e3a6979
    resource: repo://internal/daemon/doc.go
  - id: openwiki-source-3e99867f39add63451b5c30c
    resource: repo://internal/secrets/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Configuration and state

Outpost is a single local binary with no external database. Its durable state is a handful of files you can inspect, back up, and reason about; everything else is rebuilt in memory at startup. This page maps where each piece lives and which changes need only a reload, an upstream restart, or a full daemon restart.

## Durable files

| File | Default location | Created by | Contents |
|---|---|---|---|
| `outpost.yaml` | `$XDG_CONFIG_HOME/outpost/outpost.yaml` (via `os.UserConfigDir()`, falling back to `./outpost.yaml`) | `outpost init` | Server, upstreams, clients (token hashes only), policies, security toggles |
| Master key | `secrets.master_key_path` in config | `outpost init` | 32-byte hex-encoded key, file mode `0600`, parent dir `0700` |
| Vault (`secrets.enc`) | `secrets.vault_path` in config | `outpost init` | AES-256-GCM encrypted secret map; see [Secrets and credential brokering](../security/secrets-and-credential-brokering.md) |
| Audit log | `observability.audit_log` | daemon (append) | Ed25519-signed, hash-chained JSONL events |
| Audit keypair | `audit.key` / `audit.pub` beside the master key unless `security.audit_sign` paths are set | `outpost init` / daemon | Signing key and public key for offline `audit verify` |
| TOFU pins | `security.tofu.store_path`, defaulting to `<dir(audit_log)>/tofu.json` | daemon (on discovery) | HMAC-authenticated tool-definition pins |

`outpost init` provisions the `0700` config/data directories, generates the master key and the Ed25519 audit keypair, initializes an empty vault, and saves the starter config. Run it again with `--force` only if you accept breaking verification continuity: the warning is explicit that overwriting keys breaks chains signed by the old audit key.

Path defaults follow XDG on Linux: config under `os.UserConfigDir()/outpost/`, data under `$XDG_DATA_HOME/outpost` or `~/.local/share/outpost`, and the control socket under `$XDG_RUNTIME_DIR/outpost/admin.sock` (falling back to `os.TempDir()/outpost-<uid>/admin.sock`). Values inside `outpost.yaml` keep `~/…` and `$VAR` forms unexpanded so the file stays portable; each consumer expands paths at the point of use.

## Atomic writes and locking

Config and vault writes are designed for concurrent CLI use:

- `config.Save` validates, writes a `0600` temp file in a `0700` directory, `Sync()`s, then atomically `os.Rename`s over the target and best-effort syncs the parent directory.
- Config-mutating commands serialise through `config.WithLock`; vault mutations additionally take an flock on a `<vault>.lock` sidecar, so the rename never races the lock.
- YAML loading is strict: unknown or duplicate fields and trailing second documents are rejected, and nil `upstreams`/`policies` maps are normalized to empty maps.

## In-memory state (lost on restart)

These are deliberately ephemeral and rebuilt from config + rediscovery:

- The **compiler registry** of `ToolManifest` entries (per upstream/tool), rebuilt on `tools/list` sync or first `tools/call`, and invalidated on reload.
- **Session risk/IFC state** and **taint buffers**, keyed per `(client, session)` with a 30-minute idle TTL.
- **Rate-limit buckets**, loop-breaker and idempotency caches.
- **Cached OAuth tokens** in the broker (bounded, ≤5 min TTL).
- **HITL pending approvals** — suspended calls do not survive a daemon restart.
- **UI sessions/bootstrap tokens** in the embedded web UI server.

The audit logger is the exception: on startup it scans the existing `audit.jsonl`, preloads the tail ring buffer, and recovers `(lastSeq, lastHash)` so the hash chain continues across restarts. If signing is enabled it strictly re-verifies existing entries (JSON, sequence, hash, Ed25519 signature) instead of silently resetting the chain head.

## Reload boundaries

Hot reload (`outpost reload` or `SIGHUP`) swaps the active config and vault under a lock while listeners stay up, and propagates to DLP, the broker, HITL, the discovery guard (invalidating compiled tools), and the supervisor. It does **not** move listeners or re-point file destinations:

| Change | Effect |
|---|---|
| Policy rules, clients, DLP, rate limits, taint settings | Live on reload |
| Add/remove an upstream entry | Reloaded; transports start/stop as needed |
| Upstream command, args, env, sandbox, or referenced secrets | Takes effect when that upstream restarts |
| `server.listen`, `server.admin_socket`, `server.ui_listen` | Bound once at startup; reload warns and keeps the running values |
| `security.tofu` store path, detector, audit/vault paths | Restart the daemon |
| OAuth structural fields (`token_url`, `client_id`, `resource`, `scopes`) | Snapshotted per transport; restart the upstream (cached tokens are flushed on reload) |

See [Operations and reloads](../guides/operations-and-reloads.md) for the operator view and [Configuration reference](../reference/configuration.md) for every key.

## Tests

- `internal/config/config_test.go` — XDG path resolution, strict decoding, atomic save.
- `internal/daemon/controller_test.go` — reload propagation, immutable-listen warnings, registry invalidation.
- `internal/admin/service_config_test.go` — shared CLI/UI config mutation path.
