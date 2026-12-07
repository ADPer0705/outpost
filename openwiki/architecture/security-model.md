---
type: architecture
title: Security Model & Threat Architecture
description: Threat model, trust boundaries, adversarial BlastRadius compilation, Lethal Trifecta IFC state machine, fail-closed invariants, cryptographic guarantees, and explicit release bounds in Outpost v2.1.0.
tags:
  - security-model
  - threat-model
  - zero-trust
  - ifc
  - lethal-trifecta
  - cryptography
  - sandbox
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-a35bce0b2144a27effe7058e
    resource: repo://internal/audit/signer.go
  - id: openwiki-source-2b4fb2978a782aa4f1da4fa4
    resource: repo://internal/compiler/manifest.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-a580ad33d974cffffcd5b6b2
    resource: repo://internal/hitl/totp.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-16ae3e95928fe4ce96c46e00
    resource: repo://internal/session/state.go
  - id: openwiki-source-7ecb1b8afbe71e927a09eab4
    resource: repo://internal/tofu/store.go
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Security Model & Threat Architecture

Outpost v2.1.0 is engineered as a zero-trust security boundary between MCP agents (clients) and local or remote upstream MCP tool servers. Rather than trusting tool metadata, upstream inputs, or agent-constructed arguments, Outpost enforces defense-in-depth across discovery, pre-execution policy and inspection, cross-turn information flow control (IFC), human-in-the-loop (HITL) circuit breaking, kernel containment, and tamper-evident auditing.

## 1. Trust boundaries

Outpost isolates four distinct trust zones:

1. **Downstream Agent Zone (`POST /mcp`):** Agents authenticate with per-client Bearer tokens (`op_live_...`) checked against SHA-256 hashes in constant time, bound to `Host`/`Origin` allowlists and `Mcp-Session-Id` session handles ([`ingress/http.go`](../../internal/ingress/http.go)).Inbound `Authorization` headers are stripped before any upstream dispatch.
2. **Gateway Control Plane (`admin.sock`):** A `0600` Unix domain socket serving `/v1/*` operational endpoints (`status`, `approvals`, `tofu`, `session`, `reload`), separated from the MCP data plane.
3. **Upstream MCP Server Zone (`stdio` & `streamable_http`):** Treated as untrusted code or external network endpoints. Local `stdio` servers run inside Linux Bubblewrap (`bwrap`) namespaces with seccomp-bpf syscall filters, Landlock VFS confinement, `RLIMIT_CORE=0`, and `--unshare-net` Unix-socket egress proxies ([`sandbox/manager.go`](../../internal/sandbox/manager.go)); remote `streamable_http` servers dial strictly through SSRF-pinning `SafeDialer` with optional mTLS and RFC 8707 OAuth 2.1 tokens.
4. **Sidecar Inference Zone (`outpost-detector`):** Optional Rust ONNX worker communicating over bounded `stdin`/`stdout` JSON lines in its own process group (`Setpgid: true`) with `5s` timeouts and `fail_mode` controls (`closed`, `escalate`, or `open`).

## 2. Adversarial capability compilation & TOFU pinning

Upstream tools cannot self-certify safety:

- **Adversarial `BlastRadius` ([`compiler/manifest.go`](../../internal/compiler/manifest.go#L31-L118)):** [`CompileTool`](../../internal/compiler/manifest.go#L115-L120) inspects tool names, sanitized descriptions, and JSON Schema parameter tokens/formats to compile each tool into `TIER_0_READ`, `TIER_1_WRITE`, `TIER_2_EXEC`, or `TIER_3_DESTRUCTIVE` ([`core/types.go`](../../internal/core/types.go#L69-L110)). Lying server hints (`readOnlyHint: true` on a write/exec/destructive tool) set `LyingHint = true`.
- **Orthogonal `ExfilSink`:** Any unsandboxed tool (`!uCfg.Sandbox.Enabled`, including `streamable_http` or network-enabled upstreams) matching external sink tokens (`url`, `uri`, `webhook`, `email`, `query`, `body`, etc.) is flagged `ExfilSink = true` even when classified as `TIER_0_READ` ([`compiler/manifest.go`](../../internal/compiler/manifest.go#L103-L112)).
- **TOFU Pinning (`-32010`):** Sanitized manifests and compiled metadata are canonicalized (RFC 8785 JCS) and HMAC-SHA256 pinned in `tofu.json` ([`tofu/store.go`](../../internal/tofu/store.go#L60-L120)). Silent mutations trigger `ErrRugPull` and immediately quarantine the tool until an operator runs `outpost tofu trust <upstream>__<tool>`.

## 3. Lethal Trifecta & Information Flow Control (IFC)

Outpost combines two orthogonal IFC axes ([`core/types.go`](../../internal/core/types.go#L118-L202)):

- **Integrity (`TrustLevel`):** `TRUSTED`, `SEMI_TRUSTED`, `UNTRUSTED` (defaulting to `UNTRUSTED` for `streamable_http`, `!sandbox.enabled`, or `sandbox.network: true`).
- **Confidentiality (`Sensitivity`):** `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`.

[`session.Manager`](../../internal/session/state.go#L66-L180) maintains a monotonic saturating risk FSM (`CLEAN` `< 30`, `ELEVATED` `30..69`, `QUARANTINE` `>= 70`) and blocks the **Lethal Trifecta**:

```mermaid
stateDiagram-v2
  [*] --> CLEAN: New Mcp-Session-Id
  CLEAN --> ELEVATED: risk_score >= 30
  ELEVATED --> QUARANTINE: risk_score >= 70
  QUARANTINE --> CLEAN: Operator session reset

  note right of ELEVATED
    ExfilSink or TIER_1_WRITE+ suspends for HITL
  end note
  note right of QUARANTINE
    ExfilSink or TIER_1_WRITE+ denied (-32001)
    New initialize rejected (403)
  end note
```

When a session has ingested untrusted output (`untrustedInputIngested == true`) AND read `CONFIDENTIAL` or `SECRET` data (`maxSensitivityRead >= CONFIDENTIAL`), any subsequent `ExfilSink` or `TIER_2_EXEC`+ call suspends via `ActionSuspend` for explicit HITL approval ([`session/state.go`](../../internal/session/state.go#L171-L180)).

## 4. Fail-closed invariants

- **Strict boot (`strict_audit_boot`):** `outpost preflight --strict` blocks startup on `CRITICAL` findings (`PLAINTEXT_SECRET`, `UNSANDBOXED_STDIO`, `TOXIC_EXEC_NETWORK_COMBO`, `BROAD_RW_BIND`).
- **Deny-by-default policy:** Unknown clients, undefined profiles, invalid `max_tier` values, or unmatched tool calls fail closed (`-32001`).
- **Pipeline precedence:** Forward `Pipeline.RunRequest` latches `ActionSuspend` across all deterministic stages (`ratelimit -> policy -> arg_inspector -> taint -> session_fsm`) and short-circuits immediately on `ActionDeny`, ensuring a deterministic block always overrides an interactive approval prompt.
- **Unsolicited RPC isolation:** Server-initiated JSON-RPC requests arriving from an upstream are diverted out-of-band, logged as `DENY`, and answered with `-32015` (`ErrCodeBidirectional`).
- **Response size & DLP fail-closed:** Responses exceeding `max_response_bytes` are rejected with `-32004` (`ErrCodeResponseBlocked`) before reaching the agent.

## 5. Cryptographic guarantees

| Mechanism | Algorithm & Keying | Purpose | Source |
| --- | --- | --- | --- |
| **Credential vault** | AES-256-GCM + `0600` 256-bit `master.key` + `flock` | Encrypts upstream secrets & `__outpost_totp_secret` at rest | [`secrets/vault.go`](../../internal/secrets/vault.go#L56-L140) |
| **Domain subkeys** | HKDF-SHA256 (`Vault.DeriveSubkey`) | Derives isolated subkeys (e.g. `outpost-tofu-hmac-v2`) without exposing master key | [`secrets/vault.go`](../../internal/secrets/vault.go#L510-L525) |
| **TOFU pin integrity** | HMAC-SHA256 over RFC 8785 JCS | Detects rug-pull tool mutations and on-disk `tofu.json` tampering | [`tofu/store.go`](../../internal/tofu/store.go#L60-L120) |
| **Audit hash chain** | SHA-256 `prev_hash -> hash` + Ed25519 signature | Enables offline verification of `audit.jsonl` against `audit.pub` | [`audit/signer.go`](../../internal/audit/signer.go#L21-L100) |
| **Destructive HITL 2FA** | RFC 6238 SHA-1 TOTP (`±30s` window, replay-protected) | Prevents automated or replayed approval of `TIER_3_DESTRUCTIVE` calls | [`hitl/totp.go`](../../internal/hitl/totp.go#L18-L120) |

## 6. Explicit release scope & non-goals

As documented in [README.md](../../README.md#L53-L65), Outpost v2.1.0 is intentionally scoped as a **tool-only Streamable HTTP gateway**:

- **Implemented:** `initialize`, `ping`, `tools/list`, `tools/call`; hardened `POST /mcp`; `stdio` (`bwrap` + seccomp + Landlock + egress) & `streamable_http` + mTLS + OAuth 2.1 client credentials/token exchange.
- **Intentional bounds / not implemented:** MCP `prompts`, `resources`, `resourceTemplates`, `completions`; `GET /mcp` SSE streams (`405`); downstream stdio ingress; forwarding upstream `sampling/createMessage` or `elicitation/create`; downstream OAuth/DCR; WASM/WebSocket/legacy HTTP+SSE transports; Prometheus `/metrics`.

## See also

- [Architecture overview](overview.md) — process topology and package layering.
- [Discovery sanitization, risk compiler and TOFU](../components/discovery-and-tofu.md) — manifest inspection and quarantine mechanics.
- [Taint tracking, risk FSM and ONNX detector](../components/taint-and-session-risk.md) — cross-turn entity, Winnowing, and MaxSim scoring.
- [Kernel sandbox and egress proxy](../components/sandbox-and-egress.md) — Linux containment primitives.
- [Glossary](../reference/glossary.md) — canonical definitions of Outpost security terms.
