---
type: architecture
title: Request lifecycle
description: Step-by-step path of a POST /mcp call in Outpost v2.1.0 through Host/Origin validation, bearer auth, strict JSON-RPC parsing, session binding, lazy TOFU discovery, forward pipeline, HITL suspend/resume, upstream execution, reverse onion sanitization/DLP/taint, and Ed25519 audit recording.
tags: [request-flow, jsonrpc, middleware, mcp, sequence, hitl, tofu, dlp]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b98c68c57c0df581c2295736
    resource: repo://internal/ingress/validator.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Request lifecycle

Every MCP request enters via `POST /mcp` (`GET /mcp` returns `405 Method Not Allowed` with `Allow: POST` after Host/Origin validation; `GET /healthz` returns `{"ok":true}`). This page traces a call end-to-end across Outpost v2.1.0 and catalogs every early-return and block branch.

## Sequence

<!-- openwiki: mermaid parse failed and this diagram was converted to a text fence so it does not break rendering. Fix the diagram source and restore the mermaid fence. Parser error: Heuristic: an unescaped angle bracket inside a label breaks rendering; rephrase the label. -->
```text
sequenceDiagram
  autonumber
  participant Agent
  participant Ingress as internal/ingress
  participant Mux as internal/multiplexer
  participant Guard as discovery + pipeline
  participant HITL as hitl.Gate
  participant Sup as supervisor / transport

  Agent->>Ingress: POST /mcp (Bearer + Mcp-Session-Id)
  Ingress->>Ingress: ValidateHostAndOrigin, Bearer SHA-256, MaxBytesReader
  Ingress->>Ingress: ParseStrictJSONRPC, bind session, Traceparent
  Ingress->>Mux: HandleMessage(clientID, raw)
  Mux->>Guard: LookupTool / lazy syncUpstreamTools (Sanitize + Compile + TOFU)
  Mux->>Guard: RunRequest (ratelimit -> policy -> arg -> taint -> session)
  Guard-->>Mux: Decision (Allow | Mutate | Suspend | Deny)
  alt ActionSuspend
    Mux->>HITL: WaitApproval (admin.sock / TOTP)
    HITL-->>Mux: Approve / Deny (-32013)
  end
  alt Idempotency cache hit
    Mux->>Guard: RunResponse (cached payload)
  else Forward to upstream
    Mux->>Sup: acquireSession -> ensureInitialized -> roundTripWithRetry
    Sup-->>Mux: upstream JSON-RPC response
    Mux->>Guard: RunResponse (sanitizer -> dlp -> session -> taint -> ratelimit)
  end
  Mux->>Mux: recordAudit (Ed25519 hash-chained event)
  Mux-->>Ingress: JSON-RPC 2.0 response
  Ingress-->>Agent: HTTP 200 (or 202 for allowed notifications)
```

```
Agent             ingress              multiplexer       discovery/pipeline      hitl.Gate     supervisor/transport
  │                  │                      │                    │                   │                 │
  ├─POST /mcp ──────►│                      │                    │                   │                 │
  │  Host/Origin ────┤                      │                    │                   │                 │
  │  Bearer token ───┤ (sha256 subtle eq)   │                    │                   │                 │
  │  MaxBytesReader ─┤ (413 if >MaxBody)    │                    │                   │                 │
  │  Strict JSON-RPC ┤ (400 if batch/bad)   │                    │                   │                 │
  │  Mcp-Session-Id ─┤ (mint or bind)       │                    │                   │                 │
  │  Traceparent ────┤ (strip Auth hdr)     │                    │                   │                 │
  │                  ├─HandleMessage ──────►│                    │                   │                 │
  │                  │                      ├─LookupTool/sync ──►│ (Sanitize+Compile+TOFU)             │
  │                  │                      ├─RunRequest ───────►│ (rate→policy→arg→taint→session)     │
  │                  │                      │◄──Decision─────────┤                   │                 │
  │                  │                      ├─(if SUSPEND) ──────┼──────────────────►│ (admin.sock/TOTP│
  │                  │                      ├─(if idemp hit) ──► return cached response                │
  │                  │                      ├─acquireSession ────┼───────────────────┼────────────────►│
  │                  │                      ├─initialize once ───┼───────────────────┼────────────────►│
  │                  │                      ├─roundTripWithRetry ┼───────────────────┼────────────────►│
  │                  │                      │◄─────────────────── upstream result ─────────────────────┤
  │                  │                      ├─restore client id  │                   │                 │
  │                  │                      ├─RunResponse ──────►│ (sanitize→dlp→session→taint→rate)   │
  │                  │                      ├─recordAudit (Ed25519 chained event)    │                 │
  │◄──200 JSON-RPC ──┤◄─────────────────────┤                    │                   │                 │
```

## Step 1 — Host, Origin & Authentication

[`HTTPHandler.handleMCP`](../../internal/ingress/http.go#L117-L236) validates transport security headers before reading any body:

1. [`ValidateHostAndOrigin`](../../internal/ingress/hardening.go#L21-L45) checks `r.Host` against loopback names (`localhost`, `127.0.0.1`, `::1`, respecting configured listener port) or `server.allowed_hosts`, and checks any non-empty `Origin` header against `server.allowed_origins` (`403 Forbidden` with `-32001` on failure).
2. `authenticate` verifies `Bearer <token>` (case-insensitive `"Bearer "` prefix) by computing `sha256:<hex>` and comparing in constant time (`crypto/subtle`) against `cfg.Auth.Clients` (`401 Unauthorized` with `WWW-Authenticate: Bearer realm="outpost"` and `-32001` on failure).

## Step 2 — Body Limit, Strict JSON-RPC, Header Strip & Session Binding

1. **Bounded read:** `r.Body` is wrapped in `http.MaxBytesReader(w, r.Body, maxBytes)` where `maxBytes` defaults to 4 MiB (`defaultMaxIngressBodyBytes`) unless `server.max_body_bytes > 0` ([`http.go`](../../internal/ingress/http.go#L140-L156)). Exceeding the limit returns **HTTP `413 Request Entity Too Large`** with JSON-RPC `-32600` (`request body exceeds <N> bytes`) rather than truncating. Other read errors return `400` (`-32700`).
2. **Strict JSON-RPC 2.0 parse:** [`ParseStrictJSONRPC`](../../internal/ingress/validator.go#L21-L51) rejects non-object payloads and malformed JSON with `-32700`, and rejects empty bodies, JSON batch arrays (`[...]`), non-`"2.0"` `jsonrpc` versions, non-scalar IDs (objects/arrays/booleans/floats), and missing `method` fields with `-32600` (**HTTP `400`**).
3. **`Mcp-Method` check & credential strip:** Any non-empty `Mcp-Method` header must equal `msg.Method` (`400`, `-32600`), and `r.Header.Del("Authorization")` strips inbound client tokens unconditionally ([`http.go`](../../internal/ingress/http.go#L165-L173)).
4. **Client-bound `Mcp-Session-Id`:**
   - `initialize` rejects clients with an active quarantined session (`403 Forbidden`, `-32001`), enforces `initialize` rate limits (`2 req/s`, burst `5`), mints a fresh 128-bit random session ID bound to `clientID`, evicts sessions idle over `30m`, and sets `Mcp-Session-Id` on the response.
   - Non-`initialize` calls supplying `Mcp-Session-Id` must match both an active session and the authenticated `clientID` (`404 Not Found` on mismatch or expiry).
   - Omitting `Mcp-Session-Id` fails with `400` (`-32600`) when `server.require_session_id: true`, or falls back to `"default:" + clientID`.
5. **Trace context:** `parseOrMintTrace` preserves valid inbound W3C `Traceparent` trace IDs (minting a fresh span ID) or generates a random 16-byte trace ID, writes `Traceparent` on the response, and stores `core.RequestMeta` (including `X-Idempotency-Key`) in `context.Context` ([`http.go`](../../internal/ingress/http.go#L209-L218)).

## Step 3 — Multiplexer Dispatch & Notification Fast Path

[`Multiplexer.HandleMessage`](../../internal/multiplexer/multiplexer.go#L228-L269) handles notifications (`id` absent or `null`) by broadcasting only `notifications/roots/list_changed` and `notifications/progress` to all currently `HEALTHY` upstreams (ignoring other notifications) and returning `(nil, nil)`, which `ingress` answers with HTTP `202 Accepted`.

Otherwise it dispatches by method:

| Method | Behavior |
| --- | --- |
| `initialize` | Static response (`protocolVersion: "2024-11-05"`, `tools.listChanged: false`, build `version`) |
| `ping` | Empty `{}` result |
| `tools/list` | 30s concurrent upstream discovery + sanitization/compiler/TOFU + policy filtering |
| `tools/call` | Full security pipeline, HITL gate, upstream forwarding, response pipeline, audit |
| anything else | `-32601` (`method not supported by gateway: <method>`) |

## Step 4 — `tools/list` Discovery & Filtering

[`handleToolsList`](../../internal/multiplexer/multiplexer.go#L336-L383) fans out concurrently to every configured upstream with a 30-second per-upstream timeout:

1. `syncUpstreamTools` acquires the upstream session and calls upstream `tools/list`.
2. Records `ToolCount` on the supervisor.
3. If `ToolGuard` (`internal/discovery`) is attached, sanitizes descriptions/schemas/annotations (stripping Unicode Tags/Bidi/zero-width/ANSI), compiles each tool's verified `BlastRadius` tier and `ExfilSink`, verifies or pins via TOFU HMAC, and writes a `DENY` audit record (`client_id: "gateway"`) for quarantined tools.
4. Quarantined or policy-denied (`EvaluatePolicyWithTier`) tools are omitted; remaining tools are prefixed with `<upstream>__`. Failing upstreams are omitted silently.

## Step 5 — `tools/call` Execution Path

1. **Qualified name parsing:** Splits `params.name` on the first `__` (`-32602` if missing/malformed). Resolves default `TrustLevel` and `Sensitivity` via `resolveUpstreamLattice` ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L563-L574)).
2. **Lazy discovery & TOFU check:** Calls `toolGuard.LookupTool(upstream, tool)`; if absent, serializes one lazy `syncUpstreamTools` under `upstreamSyncLock(upstreamName)`. If quarantined, audits `DENY` and returns `-32010` immediately before running interceptors or starting other paths. Sets `CallContext.CompiledTier`, `ExfilSink`, and `Labels["lying_hint"]` (`multiplexer.go#L439-L475`).
3. **Pre-execution `Pipeline.RunRequest`:** Evaluates in order ([`daemon.go`](../../internal/daemon/daemon.go#L278-L286)):
   1. `ratelimit.Limiter` — enforces per-(client, upstream, tool) token buckets, validates `TIER_1+` cached idempotent response (`idempotency_cached_result`), and enforces canonical-arg loop limits (`-32014`).
   2. `interceptor.PolicyInterceptor` — checks glob rules + fail-closed `max_tier` (`ALLOW`, `DENY` `-32001`, or `SUSPEND` for `ask`).
   3. `inspector.ArgInspector` — unwraps up to two encoding layers and blocks null bytes, `..`/sandbox root escapes, SSRF/metadata URIs, write/DDL SQL on `TIER_0_READ`, and shell metacharacters on identifier/target parameters (`-32011`).
   4. `taint.Store` — checks outbound `ExfilSink` / `TIER_1+` args against session tainted entities, Base64/URL forms, cumulative Salami buffers, Winnowing shingles, and (on `ExfilSink`) Tier-2 semantic clause MaxSim (`-32012` or `SUSPEND`).
   5. `session.Manager` — enforces `QUARANTINE` capability revocation (`DENY` `-32001`), Lethal Trifecta gating, post-untrusted `ExfilSink` call budgets, and `ELEVATED` escalation (`SUSPEND`).
4. **HITL suspension (`ActionSuspend`):** If no `ActionDeny` occurred and at least one validator suspended, `multiplexer` calls `hitl.Gate.WaitApproval` ([`gate.go`](../../internal/hitl/gate.go#L129-L267)), auditing `SUSPEND` and blocking until operator `approve`/`deny` via `admin.sock` (with replay-protected TOTP if `RequiresOTP` and configured), timeout, or caller disconnect (`-32013`).
5. **Idempotency cache short-circuit & commit:** On `idempotency_cached_result` hit, runs `Pipeline.RunResponse` on the cached payload, audits `ALLOW` (`idempotency-cache-hit`), and returns without calling the upstream ([`multiplexer.go`](../../internal/multiplexer/multiplexer.go#L497-L514)). Otherwise `Pipeline.CommitRequest` commits deferred stateful counters (Salami buffers, loop timestamps, and post-untrusted sink budgets).
6. **Upstream forwarding (`45s` `defaultCallTimeout`):** `acquireSession` calls `supervisor.GetTransport` (auto-starting `on_demand` upstreams), lazily runs `ensureInitialized`, and sends unprefixed `tools/call` via `roundTripWithRetry` (retrying once on HTTP 404 `ErrSessionExpired`). Transport/upstream failures return `-32002` or `-32003` with verdict `ERROR`.
7. **ID restoration & reverse onion `Pipeline.RunResponse`:** Sets `upstreamResp.JSONRPC = "2.0"` and `upstreamResp.ID = msg.ID`, then runs in reverse order:
   - `sanitizer` strips hidden Unicode & ANSI sequences (`MUTATE`);
   - `dlp` enforces `max_response_bytes` (`-32004` `DENY`) and redacts Vault secrets, regex credentials, and high-entropy strings (`MUTATE`, elevating `DynamicSensitivity` to `SECRET`);
   - `session` updates `maxSensitivityRead`, untrusted flags, multi-turn injection scores (heuristic + ONNX worker), and saturating monotonic `riskScore`;
   - `taint` extracts entities, Winnowing shingles, and Tier-2 clause embeddings from confidential/entity-bearing outputs;
   - `ratelimit` caches successful `TIER_1+` idempotent results with `idempotency_ttl`.
8. **Signed audit recording:** Records one `audit.Event` (with DLP-scrubbed reason) queued to `audit.Logger` for Ed25519 hash-chain signing and OTLP export.

## Failure matrix

| Failure point | HTTP status | JSON-RPC code | Meaning |
| --- | --- | --- | --- |
| Evil `Host` / untrusted `Origin` | 403 | `-32001` | DNS rebinding / CSRF rejected |
| Missing/invalid Bearer token | 401 | `-32001` | Authentication failure |
| Body exceeds `max_body_bytes` | 413 | `-32600` | Request payload too large |
| Non-2.0, batch, invalid ID, `Mcp-Method` mismatch | 400 | `-32700` / `-32600` | Strict JSON-RPC violation |
| Unknown/mismatched `Mcp-Session-Id` | 404 | `-32001` | Client-bound session rejected |
| Unsupported method | 200 | `-32601` | Gateway only serves tool methods |
| Malformed `<upstream>__<tool>` | 200 | `-32602` | Invalid tool parameters |
| TOFU quarantine / rug-pull | 200 | `-32010` | Mutated or untrusted tool manifest |
| Argument inspection block | 200 | `-32011` | Traversal / SSRF / SQL / shell injection |
| Cross-turn taint block | 200 | `-32012` | Entity / Salami / shingle / MaxSim exfil |
| HITL reject / timeout / bad TOTP | 200 | `-32013` | Operator denied or approval expired |
| Token bucket or loop breaker | 200 | `-32014` | Rate or canonical repeat threshold hit |
| Policy / quarantine denial | 200 | `-32001` | Denied by rule, `max_tier`, or `QUARANTINE` |
| Upstream unavailable / exec fail | 200 | `-32002` / `-32003` | Supervisor or upstream failure |
| Response exceeds `max_response_bytes` | 200 | `-32004` | Outbound DLP bulk-exfil block |

## See also

- [Architecture overview](overview.md) — package layering and pipeline assembly.
- [Security Model & Threat Architecture](security-model.md) — trust boundaries, IFC lattice, and cryptographic invariants.
- [HTTP ingress](../components/ingress.md) — strict validation and session binding.
- [Argument inspection, rate limits and DLP](../components/inspection-and-dlp.md) — pre/post filter internals.
- [Error codes](../reference/errors.md) — consolidated error code reference.
