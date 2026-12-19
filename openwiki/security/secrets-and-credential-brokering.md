---
type: security
title: Secrets and credential brokering
description: Encrypted vault design, secret:// resolution hygiene, HKDF subkeys, and per-upstream OAuth 2.1 brokering with mTLS — never bearer passthrough.
tags: [security, secrets, vault, oauth, mtls]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-5d6598c6d27663afaeaf71c3
    resource: repo://internal/broker/doc.go
  - id: openwiki-source-38bd236588c2f1109d628493
    resource: repo://internal/broker/oauth.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-3e99867f39add63451b5c30c
    resource: repo://internal/secrets/doc.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-cc79947e5559fa4024848faa
    resource: repo://internal/transport/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Secrets and credential brokering

Outpost's credential doctrine: **secrets exist in exactly one encrypted file, are resolved at the last responsible moment, and the inbound client's token is never forwarded upstream.** Errors surface as upstream-exec failures (`-32003`) or preflight CRITICALs; there is deliberately no plaintext fallback path.

## The vault (`internal/secrets`)

- **At rest:** JSON envelope encrypted with **AES-256-GCM** under a 32-byte hex master key (`0600` file, `0700` parent). Writes are atomic (temp file → fsync → rename); mutations serialise with an in-process mutex **and** an flock on `<vault>.lock` (sidecar, avoiding inode-replacement races); readers are lock-free over atomic snapshots.
- **Disk-backed, no plaintext cache:** the vault does not retain a decrypted map. DLP snapshots on boot/reload, the supervisor resolves at upstream launch, the broker resolves per token fetch — plaintext lives only in short-lived locals. Consequence: CLI changes are visible immediately to new resolutions without IPC.
- **`secret://` resolution:** exact (`env: "secret://x"`) and inline (`"Bearer secret://x"`) forms; batch via `ResolveMap`. Names matching reserved prefix **`__outpost_`** (e.g. the HITL TOTP seed `__outpost_totp_secret`) are refused for resolution and for `outpost secret` mutation — the gateway's own secrets cannot be handed to upstreams.
- **Domain subkeys:** `DeriveSubkey` runs HKDF-SHA256 (domain as info). The daemon derives the TOFU store HMAC key (`outpost-tofu-hmac-v2`, 32 B) this way, so no subsystem shares the master key directly.

## Getting secrets to children without leaking them

- Stdio transports pass resolved values via `exec.Cmd.Env`, **never** as `bwrap --setenv` argv — so nothing appears in `/proc/<pid>/cmdline`. Env names are validated for both vault-resolved and sandbox-override values.
- `secret set` prefers masked stdin; argv values trigger an explicit warning (visible in `ps`/shell history) and a **1 MiB** cap.
- Preflight statically hunts plaintext secrets in config (env, headers, URL userinfo/query, OAuth fields, external `mcp.json`) — known token prefixes and entropy heuristics — as CRITICAL findings.

## OAuth 2.1 brokering (`internal/broker`)

For `streamable_http` upstreams with `oauth:` configured, the broker mints and caches tokens and injects `Authorization: Bearer …` per request. **The inbound MCP client's token is never passed through.**

- **Grants:** `client_credentials` (default) and RFC 8693 `token_exchange` (`subject_token`, `access_token` type). Requests carry RFC 8707 `resource` audience and space-delimited `scope` when configured. `client_secret`/`subject_token` resolve via `secret://`; a `secret://` reference with no vault fails closed.
- **Endpoint hardening:** `https://` required (plain HTTP only for true loopback hosts when `allow_loopback`); redirects rejected (no scheme downgrade / cross-origin secret leak); dialed via `SafeDialer` (SSRF-pinned, no proxy-env inheritance) with `BuildTLSConfig` (custom CA / mTLS client certs); responses capped at 256 KiB, error snippets at 512 B, tokens must be non-empty, NUL/CR/LF-free, `token_type` empty-or-Bearer.
- **Caching:** keyed by `(upstream, tokenURL, grantType, clientID, resource, scopes)`; TTL ≤5 min bounded by `expires_in`, refreshed within 10 s of expiry, ≤10 s tokens returned uncached, ≤256 entries with oldest-expiry eviction. Network calls run outside the lock (a slow IdP blocks only its own upstream); concurrent misses may duplicate fetches.
- **Reload nuance:** `SetVault` bumps a generation counter and flushes the cache so in-flight pre-reload fetches cannot repopulate it with stale credentials; structural fields snapshotted into the transport's `HeaderProvider` (token URL, client ID, resource, scopes) still need an upstream restart.

## mTLS and custom CA

`tls.ca_file`, `tls.client_cert`, `tls.client_key` apply to both upstream calls and token-endpoint calls. TLS 1.2+ is enforced; redirect credential stripping and SSRF pinning are covered in [Sandbox, network, and runtime limits](sandbox-network-and-runtime-limits.md).

Operator procedures: [Secrets and credentials](../guides/secrets-and-credentials.md). Known limits to plan around: no master-key rotation API, and DLP needs a reload to see new values.
