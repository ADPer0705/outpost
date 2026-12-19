---
type: security
title: Identity and access (IAM)
description: Outpost IAM model — bearer clients, policy profiles with blast-radius caps, UI session auth, and the control-socket trust boundary.
tags: [security, iam, authorization, authentication]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-0594ae366e5d177c2843cc09
    resource: repo://internal/control/doc.go
  - id: openwiki-source-97e6b817dd8b91e2312a2551
    resource: repo://internal/ingress/doc.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-8fd0fd608dc5f7869ae35b4a
    resource: repo://internal/interceptor/doc.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
  - id: openwiki-source-862d201b8158fc59090a86b7
    resource: repo://internal/ui/auth.go
  - id: openwiki-source-f4584b15e803db7e19d9a7da
    resource: repo://internal/ui/server.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Identity and access (IAM)

Outpost has four distinct identity planes, each with its own credential type. There is no user database, password store, or downstream OAuth: identities are operator-issued and verified locally.

| Plane | Who | Credential | Verified where |
|---|---|---|---|
| Agent → gateway | MCP client (agent) | Bearer token (`op_live_…`), stored as `sha256:<hex>` | Ingress, constant-time hash compare |
| Operator → daemon | CLI user | Unix socket filesystem access + `SO_PEERCRED` UID | Control server |
| Operator → Web UI | Browser user | Single-use bootstrap token → HttpOnly session + CSRF token | UI server |
| Gateway → upstream | Outpost itself | Vault `secret://`, OAuth-brokered tokens, mTLS certs | Broker/transport (never the client's token) |

## Downstream clients (agent identity)

`auth.clients[]` entries bind `{id, token_hash, policy_profile}`. Tokens are minted by `outpost client add|rotate` and shown **once**; only the SHA-256 hash persists (`token_hash` is `json:"-"` so hashes never leak into JSON output). Ingress requires exactly one `Authorization: Bearer` header (duplicates → `401`), hashes the presented token, and compares against configured hashes; the header is stripped before dispatch so downstream stages never see it. Unknown clients, unbound profiles, and undefined profiles all deny before any upstream contact (`-32001`).

Sessions (`Mcp-Session-Id`) are **bound to the authenticated client**: cross-client presentation fails, duplicates are rejected, and quarantined clients cannot mint new sessions.

## Authorization: policy profiles

Per client, the bound `policies.<profile>` decides every call via `EvaluatePolicyWithTier`:

- Rules are ordered glob matches (`upstream`, `tools` with `*`/`?`; `*` crosses `/`), **first match wins**, falling back to the profile `default` (`allow|deny|ask`; unrecognized defaults to `deny`).
- `allow` passes; `deny` rejects (`-32001`); `ask` suspends for HITL (and requires TOTP on `TIER_3_DESTRUCTIVE`).
- Optional `max_tier` caps the *compiled* blast radius (`TIER_0_READ`…`TIER_3_DESTRUCTIVE`) — a rule cannot bless a destructive tool as read-only. Invalid `max_tier`, a missing compiled tier on a `max_tier` rule, or a nil/empty target fails closed.
- Authorization is also **discovery-time**: tools a client may not call are filtered out of its `tools/list`, so agents cannot probe what they cannot use.
- `outpost policy check` dry-runs static rules offline, but with an empty runtime tier it cannot reproduce live `max_tier` outcomes — the daemon's verdict is authoritative.

The pipeline's verdict precedence matters here: `DENY` short-circuits immediately, `SUSPEND` latches while remaining deterministic stages still run (a later `DENY` overrides the human prompt), and unhandled actions fail closed.

## Operator plane: control socket

The `/v1/*` control API authenticates by **filesystem, not tokens**: socket parent dir `0700` owned by the operator, socket `0600`, `SO_PEERCRED` UID enforcement, stale-socket probing so a second daemon cannot silently take over. Anyone who can write to `admin.sock` can reload config, restart upstreams, decide approvals, and reset sessions — protect the socket path like a root shell. Its 64 KiB body cap and JSON error shape are documented in [Control plane API](../reference/control-plane-api.md).

## Web UI plane

No passwords exist. `outpost ui` (or `serve --ui`) mints a **single-use bootstrap token** (32 CSPRNG bytes, 5-min TTL, ≤64 outstanding) embedded in a one-time URL; exchange yields an HttpOnly `outpost_ui_session` cookie (12 h sliding idle) plus a per-session CSRF token required (`X-Outpost-CSRF`) on every mutation, behind Host/Origin guards and security headers. UI organization mirrors the CLI through the shared `admin.Service`, so UI mutations get the same strict-boot gating and reload reporting. Treat a bootstrap URL as a live credential. See [Web UI](../guides/web-ui.md).

## Upstream identity (outbound)

Outpost presents *its own* identity upstream, never the agent's bearer token: static `secret://` headers/env resolved at launch, mTLS client certificates (`tls.client_cert/key` + custom CA), or OAuth 2.1 tokens minted per upstream by the broker with RFC 8707 audience binding. Details in [Secrets and credential brokering](secrets-and-credential-brokering.md).
