---
type: how-to
title: Troubleshooting
description: Symptom-first diagnosis using JSON-RPC error codes, HTTP statuses, doctor findings, and audit events.
tags: [guide, troubleshooting, errors, doctor]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-2cd8b3df87cf1621c867d8d6
    resource: repo://internal/detector/doc.go
  - id: openwiki-source-423183bc9d7f5656e8b78837
    resource: repo://internal/dlp/doc.go
  - id: openwiki-source-97e6b817dd8b91e2312a2551
    resource: repo://internal/ingress/doc.go
  - id: openwiki-source-f981c06d813dd02807c2fcb4
    resource: repo://internal/ratelimit/doc.go
  - id: openwiki-source-eed24f57a4c29b4e7d056d53
    resource: repo://internal/taint/doc.go
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Troubleshooting

> [!TIP]
> **Fastest triage path:** run `outpost doctor --strict` first (catches static config, sandbox, key, and permission issues), then `outpost audit tail --lines 30` (shows what the runtime actually decided and why). Match your symptom below; full code tables live in [Errors and limits](../reference/errors-and-limits.md).

## `401` / `-32001` — authentication or policy

- **401 with `WWW-Authenticate: Bearer realm="outpost"`:** missing, malformed, or wrong bearer token; duplicate `Authorization` headers are also rejected. Re-mint with `outpost client rotate <id>` and update the agent.
- **403:** `Host`/`Origin` failed the DNS-rebinding check — add the host/origin your client actually sends to `server.allowed_hosts`/`allowed_origins`, or keep the client on loopback.
- **`-32001` on a specific tool:** policy deny, `max_tier` exceeded, or a QUARANTINE session. Run `outpost policy check <client> <upstream> <tool>` (static rules only), then `outpost session ls` for live risk.

## `400` / `-32700` / `-32600` — malformed request

Batch arrays, non-`"2.0"` versions, fractional/non-scalar IDs, `Mcp-Method` mismatch, duplicate `Mcp-Session-Id`, or a missing session header when `server.require_session_id` is on. Bodies over `max_body_bytes` (default 4 MiB) return **413**, not truncation.

## `-32002` / `-32003` — upstream unavailable or failing

`outpost upstream ls` + `outpost status` show state (`failed` after the restart circuit-breaker). For stdio: check the command exists and survives the sandbox (try `--no-sandbox` briefly in dev to separate sandbox faults from server faults; inspect stderr in the audit log). For HTTP: check URL, TLS CA/mTLS files, and whether the dialer is SSRF-blocking a private/loopback address (`allow_loopback` is the dev-only escape hatch).

## `-32004` — response blocked

The response (plus error text) exceeded `security.dlp.max_response_bytes` (default 512 KiB). Raise the cap deliberately or fix the upstream to paginate — the cap is a safety bound, not a suggestion.

## `-32010` — tool quarantined (TOFU)

The tool definition changed since pinning, or new tools pin as quarantined. Review with `outpost tofu ls`; trust only verified changes. See [Incident response](incident-response.md#1-tool-quarantined-after-a-definition-change-possible-rug-pull).

## `-32011` — argument inspection

A decoded argument variant looked like traversal, a sensitive path, an SSRF/metadata URI, writable SQL on a read tool, or shell injection. Remember inspection runs on *unwrapped* variants (Base64/URL/hex/HTML/fullwidth/nested JSON) — the raw argument can look innocent.

## `-32012` — taint exfiltration block

Sensitive content from earlier turns matched this call's arguments (entity/Base64/Salami/shingle match, or semantic similarity ≥ 0.80 suspend / ≥ 0.88 deny). Check `outpost session ls`; the fix is usually a session reset after review, or re-scoping the upstream's `sensitivity`.

## `-32013` — HITL rejection/timeout

Nobody approved within the timeout (default 120 s), the approval was denied, a required TOTP was wrong/replayed, or the 256-pending cap was hit. `outpost approval ls` shows what is waiting right now.

## `-32014` — rate limit or loop breaker

Token bucket exhausted (per client/upstream/tool; defaults 20 req/s, burst 40), or the same canonical arguments repeated `loop_threshold` times (default 3) within `loop_window` (default 10 s). Idempotent retries with `X-Idempotency-Key` replay cached `TIER_1_WRITE`+ results instead of re-executing — use them for write retries.

## `-32015` — unsolicited upstream RPC

The upstream tried to initiate sampling/elicitation/etc. Outpost rejects these by design; an upstream that *requires* them is incompatible with the gateway's tools-only, client-initiated model.

## Daemon/surface oddities

- **`outpost status` cannot connect:** the control socket path resolution order is `--socket` flag → `server.admin_socket` → default socket path. Check `outpost config path` and that the daemon is actually running with that socket.
- **Reload warning about `server.listen`/`ui_listen`:** listeners bind once at startup; restart the daemon (or UI) to move them.
- **`doctor` finds CRITICALs but the daemon runs:** `strict_audit_boot` is off; findings are advisory until you enable it (then only exact `(code,target)` waivers in `accepted_risks` pass, and hard invariants — invalid names, reserved refs, plaintext secrets — can never be waived).
- **UI page loads but actions 401/403:** the UI session expired (12 h idle) or the CSRF header is missing — reload the page and re-exchange the bootstrap token via `outpost ui`.
- **Semantic features behave differently than expected:** check `outpost model ls`; with `fail_mode: escalate|closed`, missing weights raise injection scores (closed also errors). Heuristic scoring always runs.
