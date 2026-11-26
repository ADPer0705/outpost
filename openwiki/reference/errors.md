---
type: reference
title: Error codes
description: Lookup table for all JSON-RPC 2.0 error codes (-32700..-32603, -32001..-32015), HTTP ingress and control-plane status codes, DecisionAction states, and failure ordering guarantees.
tags: [errors, jsonrpc, http-status, states, reference]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-af9b71c9cf0a0ea48bb9bd95
    resource: repo://cmd/outpost/main.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-98a6bc8e484a6ca1340f2cca
    resource: repo://internal/control/server.go
  - id: openwiki-source-ce0ad93f35811477bbfac2eb
    resource: repo://internal/control/types.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b98c68c57c0df581c2295736
    resource: repo://internal/ingress/validator.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Error codes

Outpost generates structured errors across HTTP ingress, the JSON-RPC gateway & security pipeline, the upstream supervisor, and the Unix-socket control plane.

## JSON-RPC 2.0 codes emitted by Outpost

Defined in [`internal/core/types.go#L31-L48`](../../internal/core/types.go#L31-L48):

| Code | Constant | Emitted by | Trigger / Meaning |
| --- | --- | --- | --- |
| `-32700` | `ErrCodeParse` | `ingress/http.go`, `validator.go`, `multiplexer.go` | HTTP body read failure or malformed non-object JSON payload |
| `-32600` | `ErrCodeInvalidRequest` | `ingress/http.go`, `validator.go`, `multiplexer.go` | Batch arrays, non-`"2.0"` `jsonrpc`, invalid/fractional `id`, empty method, `Mcp-Method` mismatch, missing `Mcp-Session-Id`, or `413` body overflow |
| `-32601` | `ErrCodeMethodNotFound` | `multiplexer.go#L147-L149` | Unsupported MCP method (`method not supported by gateway: <m>`) |
| `-32602` | `ErrCodeInvalidParams` | `multiplexer.go#L258-L265` | Missing tool name or missing `<upstream>__<tool>` delimiter |
| `-32603` | `ErrCodeInternal` | `ingress/http.go#L150-L157` | Unexpected internal `HandleMessage` error |
| `-32001` | `ErrCodeAuthOrPolicy` | `ingress/http.go`, `policy.go`, `session/state.go` | Invalid/missing bearer token, Host/Origin block, bad `Mcp-Session-Id`, policy denial (`max_tier` or rule), or `QUARANTINE` session capability revocation |
| `-32002` | `ErrCodeUpstreamUnavailable` | `multiplexer.go#L362-L366` | Supervisor failed to acquire healthy upstream transport |
| `-32003` | `ErrCodeUpstreamExec` | `multiplexer.go#L373-L377` | Upstream transport failure or upstream HTTP non-2xx (`4096` byte capped body) |
| `-32004` | `ErrCodeResponseBlocked` | `dlp/redactor.go#L95-L101`, `multiplexer.go#L384-L391` | Response size exceeded `max_response_bytes` or default response-block denial |
| `-32010` | `ErrCodeTOFURugPull` | `multiplexer.go#L317-L321` | Tool quarantined by TOFU hash mismatch or `pin_new_as_quarantined` |
| `-32011` | `ErrCodeArgInspection` | `inspector/args.go#L75-L116` | Null bytes, traversal/symlink escape, metadata/private SSRF URI, blocked SQL, or shell metacharacters |
| `-32012` | `ErrCodeTaintExfil` | `taint/store.go#L150-L199`, `taint/semantic.go#L113-L119` | Cross-turn entity/Base64/Salami/Winnowing or Tier-2 semantic MaxSim confidential exfiltration match |
| `-32013` | `ErrCodeHITLRejected` | `hitl/gate.go#L138-L155`, `multiplexer.go#L332-L338` | HITL operator rejected, invalid/replayed TOTP (`Decide`), approval timed out, caller disconnected, or no gate configured |
| `-32014` | `ErrCodeRateOrLoop` | `ratelimit/limiter.go#L117-L148` | Token-bucket exhaustion or identical-argument loop breaker tripped |
| `-32015` | `ErrCodeBidirectional` | `multiplexer.go#L490-L500` | Unsolicited upstream server-initiated RPC rejected (`sampling/createMessage`, `elicitation/create`) |

When an upstream itself returns a JSON-RPC error without triggering a response interceptor block, Outpost forwards its error body verbatim with `jsonrpc: "2.0"` and the caller's `id` restored ([`multiplexer.go#L379-L398`](../../internal/multiplexer/multiplexer.go#L379-L398)).

### Decision actions

All four [`core.DecisionAction`](../../internal/core/types.go#L22-L29) constants are actively used: `ALLOW`, `DENY`, `SUSPEND` (latched by `Pipeline.RunRequest` unless overridden by `DENY` and resolved by `hitl.Gate`), and `MUTATE` (composed across argument unwrapping, sanitization, and Vault DLP redaction in [`pipeline.go#L29-L100`](../../internal/interceptor/pipeline.go#L29-L100)).

## HTTP status matrix

### MCP Ingress (`POST /mcp`, [`ingress/http.go#L69-L165`](../../internal/ingress/http.go#L69-L165))

| Status | When | Response body |
| --- | --- | --- |
| `200` | Well-formed JSON-RPC request (results and gateway `-32xxx` errors) | JSON-RPC object |
| `202` | Valid JSON-RPC notification (`id` omitted or `null`) | empty |
| `400` | Body read error, `ParseStrictJSONRPC` failure, `Mcp-Method` mismatch, or missing `Mcp-Session-Id` (`require_session_id: true`) | JSON-RPC error (`-32700` / `-32600`) |
| `401` | Invalid or missing `"Bearer "` token (`WWW-Authenticate: Bearer realm="outpost"`) | JSON-RPC `-32001` |
| `403` | `ValidateHostAndOrigin` DNS-rebinding `Host` or untrusted `Origin` rejection | JSON-RPC `-32001` |
| `404` | Unknown, cross-client, or idle-expired `Mcp-Session-Id` | JSON-RPC `-32001` |
| `413` | Request body exceeds `server.max_body_bytes` (`http.MaxBytesReader`) | JSON-RPC `-32600` |
| `500` | Unexpected Go error returned by `HandleMessage` | JSON-RPC `-32603` |

### Other ingress routes ([`ingress/http.go#L50-L67`](../../internal/ingress/http.go#L50-L67))

- `GET /healthz`: unauthenticated `200` `{"ok":true}`.
- `GET /mcp`: checks `ValidateHostAndOrigin` (`403` on failure) and otherwise writes `405` with `Allow: POST` and `"method not allowed: use POST /mcp"`.
- Any unknown path or unsupported HTTP verb is handled by Go's `http.ServeMux` with plain-text `404` or `405`.

### Control plane (`/v1/*`, [`control/server.go#L105-L253`](../../internal/control/server.go#L105-L253))

| Status | When | Response |
| --- | --- | --- |
| `200` | Success (JSON or `application/x-ndjson` on `/v1/audit/tail`) | payload |
| `400` | Unknown action, invalid JSON / >64 KiB body (`tofu`/`approvals`), invalid OTP, or operation error | `{"error":"..."}` |
| `404` | Unknown session on `/v1/sessions/{id}/reset`, or unmatched route (plain text) | `{"error":"..."}` or mux `404` |
| `500` | `/v1/reload` error | `{"error":"..."}` |

## Enforcement & failure ordering (`tools/call`)

1. Host/Origin validation → Bearer auth (`401`) → Body cap (`413`) → `ParseStrictJSONRPC` & header checks (`400`) → Client-bound session validation (`404`/`400`)
2. Qualified name validation (`-32602`) → Cold-cache TOFU verification (`-32010`)
3. Pre-execution pipeline (`ratelimit` → `policy` → `arg_inspector` → `taint` → `session_fsm`) + HITL wait if suspended
4. Idempotency cache replay (on cache hit) OR supervisor/session acquisition (`-32002`) → Upstream call (`-32003`)
5. Response onion pipeline (`sanitizer` → `dlp` → `session_fsm` → `taint` → `ratelimit`)
6. Signed JSONL + OTLP audit emission

## See also

- [HTTP API reference](http-api.md) — full HTTP routes and envelopes.
- [Troubleshooting](../guides/troubleshooting.md) — remediation steps by symptom.
