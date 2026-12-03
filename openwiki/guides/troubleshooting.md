---
type: guide
title: Troubleshooting
description: Symptom-first diagnosis and remediation for Outpost startup blockers, HTTP/auth rejections, TOFU quarantines, argument/taint/HITL blocks, sandbox egress failures, and ONNX detector fallbacks.
tags:
  - troubleshooting
  - errors
  - debugging
  - sandbox
  - tofu
  - hitl
  - detector
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-d6955b245fb36c89fd7f42d2
    resource: repo://internal/detector/detector.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-853d399e79342e565153e3ec
    resource: repo://internal/inspector/args.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-14f0172631fa42d3eccbf638
    resource: repo://internal/preflight/preflight.go
  - id: openwiki-source-6ae57f54e129dbd55b7d47f7
    resource: repo://internal/sandbox/egress_proxy.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-7ecb1b8afbe71e927a09eab4
    resource: repo://internal/tofu/store.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Troubleshooting

## Startup & configuration blockers

| Symptom | Cause & source | Fix |
| --- | --- | --- |
| `strict_audit_boot rejected insecure config` | `security.strict_audit_boot: true` detected `CRITICAL` findings (`PLAINTEXT_SECRET`, `UNSANDBOXED_STDIO`, `TOXIC_EXEC_NETWORK_COMBO`, `BROAD_RW_BIND`, [`daemon.go`](../../internal/daemon/daemon.go#L100-L120), [`preflight.go`](../../internal/preflight/preflight.go#L1-L250)) | Run `outpost preflight` to list findings; replace plaintext env/header secrets with `secret://<name>`, enable sandboxing, restrict `allowed_domains`, and narrow `rw_binds` |
| `unresolved secret reference "secret://..."` | Key missing from AES-GCM vault ([`vault.go`](../../internal/secrets/vault.go#L402-L460)). Note both standalone `"secret://k"` and inline `"Bearer secret://k"` expand via `ResolveMap`/`ResolveValue`; inline names must match `[A-Za-z0-9_.-]+` | Run `outpost secret set <name>` and reload (`outpost reload` / restart) |
| `detector enabled but no ONNX model or embed_model_dir artifacts found` with `fail_mode: "closed"` | `security.detector.enabled: true` launched with missing ONNX weights ([`detector.go`](../../internal/detector/detector.go#L1-L250)) | Run `outpost models pull`, set `model_dir`/`embed_model_dir`, or switch `fail_mode` to `"escalate"` or `"open"` |
| `another outpost daemon is already listening on ...` | Live control socket answered dial probe ([`control/server.go`](../../internal/control/server.go#L120-L235)) | Stop the active daemon or point `--socket` to a separate runtime path |

## Ingress HTTP errors (`401`, `403`, `404`, `413`, `405`)

- **`401 Unauthorized` (`-32001` `"unauthorized: invalid or missing bearer token"`):** Token header lacks exact `"Bearer "` prefix or SHA-256 hash disagrees with `auth.clients[].token_hash` ([`ingress/http.go`](../../internal/ingress/http.go#L1-L400)). Provision a new client via `outpost client add`.
- **`403 Forbidden` (`forbidden Host header` / `forbidden Origin header`):** Non-loopback host or browser `Origin` missing from `server.allowed_hosts` / `server.allowed_origins` ([`hardening.go`](../../internal/ingress/hardening.go#L1-L91)). Add explicit allowlist entries when tunneling or proxying from browsers.
- **`404 Not Found` (`unknown or unauthorized Mcp-Session-Id`):** Session expired after 30 minutes idle or belongs to a different client ID ([`ingress/http.go`](../../internal/ingress/http.go#L1-L400)); re-run `initialize`.
- **`413 Request Entity Too Large`:** Request exceeds `server.max_body_bytes` (`4 MiB` default, [`ingress/http.go`](../../internal/ingress/http.go#L1-L400)). Raise `server.max_body_bytes` if legitimate large tool arguments are sent.
- **`405 Method Not Allowed` (`GET /mcp`):** Outpost is POST-only request/response; clients attempting legacy SSE on `GET /mcp` receive `Allow: POST` ([`ingress/http.go`](../../internal/ingress/http.go#L1-L400)).

## Tool discovery & JSON-RPC security blocks (`-32601`..`-32015`)

- **Empty `tools/list` result:** Upstreams that timed out (`30s`) are skipped silently, and any tool hidden by policy rules OR quarantined by TOFU is omitted without an error marker ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L1-L400)). Check `outpost policy check <client> <upstream> <tool>` and `outpost tofu ls`.
- **`-32602` (`invalid tool name %q: expected <upstream>__<tool>`):** Unprefixed tool name sent, or upstream key contains `__` since `tools/call` splits on the first `__` ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L1-L400)).
- **`-32601` (`method not supported by gateway`):** Outpost rejects prompts/resources/completions cleanly and supports only `initialize`, `ping`, `tools/list`, and `tools/call` ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L1-L400)).
- **`-32010` (`TOFU rug-pull quarantined`):** Upstream tool schema/description mutated after initial pin, or `tofu.json` HMAC failed ([`tofu/store.go`](../../internal/tofu/store.go#L1-L300)). Inspect diff reason with `outpost tofu ls`, then approve via `outpost tofu trust <upstream>__<tool>`.
- **`-32011` (`ArgInspector` block):** Unwrapped argument contained null byte, `..` traversal, symlink escape outside `rw_binds` (`/ro_binds` allowed on `TIER_0_READ` only), disallowed URI/metadata/private IP, stacked/non-read SQL on `TIER_0_READ` tool, or shell metacharacters on non-freeform parameters ([`inspector/args.go`](../../internal/inspector/args.go#L1-L200)).
- **`-32012` (`taint` block):** Outbound argument matched confidential entities, cumulative Salami chunks, Winnowed shingles, or semantic MaxSim similarity ([`taint/store.go`](../../internal/taint/store.go)). Clear stale session taint via `outpost session reset <session-id>` if safe.
- **`-32013` (`HITL rejected` / timed out / OTP invalid):** Operator denied, failed TOTP replay check (`"TOTP code already used"`), or `security.hitl.timeout` expired ([`hitl/gate.go`](../../internal/hitl/gate.go), [`hitl/totp.go`](../../internal/hitl/totp.go)).
- **`-32014` (`rate limit exceeded` / `loop breaker tripped`):** Client exceeded token bucket or repeated identical canonical calls `>= loop_threshold` within `loop_window` ([`ratelimit/limiter.go`](../../internal/ratelimit/limiter.go)).

## Sandboxes & transports

- **`sandbox enabled but bwrap not found`:** `StdioTransport` fails closed rather than running unsandboxed ([`transport/stdio.go`](../../internal/transport/stdio.go)). Install `bubblewrap` and verify `outpost doctor` passes `bwrap_sandbox`.
- **Upstream fails outbound HTTP inside sandbox (`403 Forbidden`):** `EgressProxy` rejected an unlisted host or `SafeDialer` blocked private/loopback/metadata IP resolution ([`egress_proxy.go`](../../internal/sandbox/egress_proxy.go#L1-L200)). Add exact/wildcard domain entries to `sandbox.allowed_domains` or enable `allow_loopback` for local development.
- **Landlock unsupported notice in `doctor`:** Kernels without Landlock ABI still run Bubblewrap namespaces + seccomp-bpf cleanly (`LandlockABIVersion() == 0`, [`doctor.go`](../../internal/cli/doctor.go#L1-L100)).
- **HTTP upstream errors (`upstream HTTP <code>`):** Error response bodies are truncated to 4096 bytes and remote requests enforce a `60s` client timeout ([`transport/http.go`](../../internal/transport/http.go#L130-L265)).
- **Sudden `ELEVATED` risk prompts with `detector.enabled: true`:** When the ONNX sidecar stops or times out (`150ms`), `fail_mode: "escalate"` raises baseline injection scores to `0.40` so risky tools prompt for HITL approval until restored ([`detector.go`](../../internal/detector/detector.go#L1-L300)).

## See also

- [Error codes](../reference/errors.md) — full status and JSON-RPC error tables.
- [Operations guide](operations.md) — remediation commands (`preflight`, `tofu`, `session`, `models`).
