---
type: architecture
title: Architecture overview
description: How Outpost v2.1.0 is assembled into a zero-trust MCP security gateway across core, firewall pipeline, sandbox/transport, ONNX detector sidecar, and daemon composition root.
tags: [architecture, packages, layering, daemon, mcp-proxy, security]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-26b8d16bf1495252d8124854
    resource: repo://internal/core/doc.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-d188bfa473f4942a6435c205
    resource: repo://internal/transport/factory.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Architecture overview

Outpost is a single Go binary (`outpost`) paired with an optional Rust ONNX sidecar (`outpost-detector`) that runs as a long-lived MCP security firewall. It accepts MCP JSON-RPC 2.0 over hardened Streamable HTTP, authenticates clients and binds sessions, enforces pre-execution security and policy controls, proxies tool discovery and tool execution across local (`stdio`) and remote (`streamable_http`) upstreams, isolates child servers at the kernel level, and records tamper-evident audit logs.

It remains a **tool-only** gateway: [`handleInitialize`](../../internal/multiplexer/multiplexer.go#L271-L285) advertises only `capabilities.tools` (`listChanged: false`), [`HandleMessage`](../../internal/multiplexer/multiplexer.go#L228-L269) dispatches only `initialize`, `ping`, `tools/list`, and `tools/call` (returning `-32601` for any other method), and unsolicited server-initiated RPC requests are isolated and rejected with `-32015`.

## Scope of Outpost v2.1.0

| Capability | State in this tree |
| --- | --- |
| Hardened Streamable HTTP ingress (`POST /mcp`, Host/Origin checks, 413 limits) | implemented |
| `GET /mcp` SSE stream / downstream stdio ingress | not implemented (`GET /mcp` returns `405`) |
| `tools/list` & `tools/call` multiplexing with `<upstream>__<tool>` namespacing | implemented, separator `__` constant |
| Pre-boot static config & `mcp.json` security auditing | implemented (`internal/preflight`) |
| Discovery Unicode/ANSI sanitization, schema risk compiler & HMAC TOFU pinning | implemented (`sanitizer`, `compiler`, `tofu`, `discovery`) |
| Token buckets, canonical loop breaker & `TIER_1+` retry idempotency cache | implemented (`internal/ratelimit`) |
| Recursive multi-encoding argument inspection (path, SSRF, SQL, shell) | implemented (`internal/inspector`) |
| Cross-turn Tier-1 taint + Tier-2 ONNX MaxSim + monotonic IFC risk FSM | implemented (`taint`, `session`, `detector`) |
| HITL yield/resume approvals + replay-protected TOTP for destructive ops | implemented (`internal/hitl`) |
| Outbound DLP (Vault Aho-Corasick, regexes, entropy, size limits) | implemented (`internal/dlp`) |
| Linux `bwrap` + seccomp-bpf + Landlock + UDS netns egress proxy + `!linux` stubs | implemented (`internal/sandbox`) |
| Outbound `SafeDialer` DNS pinning, mTLS & RFC 8707 OAuth 2.1 broker | implemented (`transport`, `broker`) |
| Ed25519 hash-chained audit trail & W3C `traceparent` OTLP spans | implemented (`internal/audit`) |
| Prompts, resources, completions, downstream OAuth, WASM, Prometheus `/metrics` | not implemented |

## Process topology

```mermaid
flowchart LR
  Agent["MCP Agent\n(Bearer + Mcp-Session-Id)"] -->|"POST /mcp"| Ingress["internal/ingress\nHost/Origin + Strict RPC"]
  Ingress --> Mux["internal/multiplexer\n(+ discovery & TOFU)"]
  Mux -->|"OnRequest (forward)"| Fwd["ratelimit → policy → inspector\n→ taint → session_fsm"]
  Fwd -->|"ActionSuspend"| HITL["internal/hitl\nHITL Gate + TOTP"]
  HITL -->|"Approved"| Sup["internal/supervisor"]
  Fwd -->|"ActionAllow"| Sup
  Sup --> Stdio["bwrap + seccomp + Landlock\n+ UDS egress proxy"]
  Sup --> HTTP["SafeDialer + mTLS\n+ RFC 8707 OAuth 2.1"]
  Stdio -->|"JSON-RPC"| UpStdio["stdio MCP server"]
  HTTP -->|"HTTPS"| UpHTTP["remote HTTP MCP"]
  UpStdio --> Rev["OnResponse (reverse)\nsanitizer → dlp → session → taint → ratelimit"]
  UpHTTP --> Rev
  Rev --> Mux
  Mux -.-> Audit["internal/audit (Ed25519 JSONL + OTLP)"]
  Fwd -.-> Det["outpost-detector (ONNX)"]
  Ctrl["internal/control (0600 admin.sock)"] -.-> Sup
  Ctrl -.-> HITL
```

```
                          TCP 127.0.0.1:30000 (Host/Origin checked)
   MCP Agent ───────────────────► ┌──────────────────────────────────────────────┐
   (Bearer + Mcp-Session-Id)      │ cmd/outpost ─► internal/cli ─► daemon.Run   │
                                  │                                              │
                                  │  internal/ingress  (POST /mcp, strict RPC)   │
                                  │         │                                    │
                                  │         ▼                                    │
                                  │  internal/multiplexer  (+ discovery & TOFU)  │
                                  │   │                                    ▲     │
                                  │   ├─► Forward Pipeline (OnRequest):    │     │
                                  │   │     ratelimit ─► policy ─► inspector│    │
                                  │   │     ─► taint ─► session            │     │
                                  │   │       └─(ActionSuspend)─► hitl.Gate│     │
                                  │   ├─► Reverse Pipeline (OnResponse): ──┘     │
                                  │   │     sanitizer ─► dlp ─► session ─► taint │
                                  │   │     ─► ratelimit                         │
                                  │   ▼                                          │
                                  │  internal/supervisor ──► internal/transport  │
                                  └───────────┬─────────────────────┬────────────┘
                                              │                     │
                                    bwrap+seccomp+Landlock    SafeDialer+mTLS
                                      + UDS egress proxy        + OAuth 2.1
                                              ▼                     ▼
                                      stdio MCP server       remote HTTP MCP

   Side channels: internal/audit (Ed25519 JSONL + OTLP), internal/secrets (AES-GCM vault),
                  internal/detector -> outpost-detector (ONNX stdio worker),
                  internal/control (0600 unix socket /v1/*)
```

## Package map

### Foundation (zero internal dependencies)

| Package | Responsibility | Key types |
| --- | --- | --- |
| `internal/core` | Domain vocabulary, JSON-RPC frames, IFC/risk types, security error codes, RFC 8785 JCS canonicalization | `JSONRPCMessage`, `CallContext`, `Decision`, `BlastRadius`, `Sensitivity`, `TrustLevel`, `CanonicalizeJSON` |
| `internal/config` | YAML configuration schema, path expansion, defaults, atomic save | `Config`, `UpstreamConfig`, `SandboxConfig`, `PolicyProfile`, `SecurityConfig` |
| `internal/secrets` | AES-256-GCM credential vault, inline/exact `secret://` resolution, HKDF subkeys | `Vault` |
| `internal/version` | Build-time semantic version and commit metadata (`-ldflags`) | `Version`, `Commit`, `String()` |

### Security engines, transports & infrastructure

| Package | Responsibility | Internal imports |
| --- | --- | --- |
| `internal/preflight` | Static pre-boot security scanner for `outpost.yaml` and external `mcp.json` | `config`, `secrets` |
| `internal/audit` | Async JSONL logger, Ed25519 hash-chain signing/verification, ring buffer, OTLP exporter | `core` |
| `internal/sanitizer` | Linear-pass Unicode smuggling & ANSI escape stripper | `core` |
| `internal/compiler` | Adversarial schema-to-`BlastRadius` tier & `ExfilSink` compiler | `config`, `core` |
| `internal/tofu` | HMAC-SHA256 authenticated TOFU pin persistence and rug-pull quarantine | `core` |
| `internal/transport` | `stdio` (`bwrap`), `streamable_http`, `SafeDialer` SSRF IP pinning, mTLS | `config` |
| `internal/broker` | RFC 8707 audience-bound OAuth 2.1 `client_credentials` & token exchange | `config`, `secrets`, `transport` |
| `internal/sandbox` | Linux seccomp-bpf, Landlock VFS, resource rlimits, UDS egress proxy, `!linux` stubs | `audit`, `config`, `transport` |
| `internal/detector` | Heuristic injection scorer, `outpost-detector` ONNX stdio IPC, pinned model download | `config` |
| `internal/inspector` | Recursive multi-encoding unwrapper, path/URL/SQL/shell inspection | `config`, `core` |
| `internal/dlp` | Response size bounds, Vault Aho-Corasick matcher, regex & entropy credential redactor | `config`, `core`, `secrets` |
| `internal/ratelimit` | Token buckets, canonical-arg loop breaker, `TIER_1+` idempotency cache | `config`, `core` |
| `internal/taint` | Cross-turn entity/Base64/Salami/Winnowing shingle tracking & Tier-2 clause MaxSim | `config`, `core`, `inspector` |
| `internal/session` | Lethal Trifecta IFC lattice & monotonic saturating risk FSM | `config`, `core`, `taint` |
| `internal/control` | `0600` Unix socket HTTP API server, client, status/TOFU/approval/session DTOs | `audit`, `core` |
| `internal/hitl` | Approval yield/resume gate, desktop notifications, replay-protected TOTP verifier | `audit`, `config`, `control`, `core`, `secrets` |
| `internal/interceptor` | `Pipeline` orchestrator & `PolicyInterceptor` with fail-closed `max_tier` checks | `config`, `control`, `core` |
| `internal/supervisor` | Upstream process lifecycle, backoff, circuit breaker, idle reaping, reload | `config`, `control`, `core`, `secrets`, `transport` |
| `internal/multiplexer` | MCP dispatch, `ToolGuard`/`ApprovalWaiter` integration, server-RPC blocking | `audit`, `config`, `core`, `interceptor`, `supervisor`, `transport` |
| `internal/discovery` | Combines `sanitizer`, `compiler`, and `tofu` into `multiplexer.ToolGuard` | `compiler`, `config`, `multiplexer`, `sanitizer`, `tofu` |
| `internal/ingress` | Host/Origin hardening, strict scalar JSON-RPC validation, bearer auth, sessions | `core`, `interceptor`, `multiplexer` |
| `internal/daemon` | Composition root wiring every security engine, transport hook, server, and signal | all subsystem packages |
| `internal/cli` | Cobra CLI tree (`preflight`, `tofu`, `approvals`, `totp`, `session`, `models`, etc.) | `audit`, `config`, `control`, `daemon`, `detector`, `hitl`, `interceptor`, `preflight`, `sandbox`, `secrets`, `tofu`, `version` |
| `detector/` (Rust) | Standalone `outpost-detector` binary serving ONNX injection & embedding inference | `ort`, `tokenizers`, `serde_json` |

### Acyclic dependency invariants

- `internal/core` imports nothing inside the module (`go.mod` only uses standard library + `cobra`, `yaml.v3`, `x/sys`, `x/time`).
- Only `internal/daemon` acts as the composition root linking independent packages across interfaces (`transport.SandboxHook`, `transport.HeaderProvider`, `multiplexer.ToolGuard`, `multiplexer.ApprovalWaiter`, `taint.SemanticEmbedder`, `session.InjectionClassifier`, and `control.Controller`).

## Boot sequence

[`daemon.New`](../../internal/daemon/daemon.go#L128-L306) performs all construction and validation before opening any listening socket:

1. Loads `outpost.yaml` via `config.Load`; if `security.strict_audit_boot` is enabled, runs `preflight.CheckConfig` and aborts boot if any `CRITICAL` finding exists.
2. Opens the AES-256-GCM vault (`secrets.OpenVault`).
3. Loads or generates the Ed25519 signing keypair when `security.audit_sign.enabled` is true (`audit.LoadOrCreateSigner`), falling back to `<dir(master_key_path)>/audit.{key,pub}`, and starts `audit.NewSignedLogger`.
4. Derives a 32-byte domain subkey via `vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)` and opens `tofu.Store` when TOFU is enabled.
5. Starts `detector.NewService` (launching `outpost-detector` if `security.detector.enabled` is true, honoring `fail_mode: closed | escalate | open`).
6. Instantiates `broker.Manager`, `sandbox.NewManager`, and the `supervisor.Supervisor` with a transport factory closure reading `d.cfg` under `d.mu.RLock` and attaching `SandboxHook` and OAuth `HeaderProvider`.
7. Constructs `dlp.Redactor`, `taint.Store` (wired to `detSvc`), `session.Manager` (wired to `detSvc` with `taintStore.ResetSession` callback on session expiry/reset), and `hitl.Gate`.
8. Builds the 7-stage `interceptor.Pipeline`: `ratelimit`, `policy`, `argInspector`, `taint`, `session`, `dlp`, `sanitizer`.
9. Attaches `discovery.Guard`, `hitl.Gate`, and `dlpRedactor.RedactText` to `multiplexer.Multiplexer`, then constructs `ingress.HTTPHandler` (attaching `sessionMgr.HasQuarantinedClient`), the MCP `http.Server`, and `control.Server`.

`daemon.Run` then starts `control.Server`, triggers `supervisor.StartEager`, and listens on HTTP until `SIGINT`/`SIGTERM` (handling `SIGHUP` reloads).

## Request and response interception model

- **Forward (`Pipeline.RunRequest`):** Evaluates `ratelimit -> policy -> arg_inspector -> taint -> session_fsm` (`dlp` and `sanitizer` return `ALLOW`). `ActionDeny` short-circuits immediately; `ActionMutate` records mutations and continues; `ActionSuspend` latches across remaining deterministic validators so a later `ActionDeny` always overrides an interactive HITL prompt (`internal/interceptor/pipeline.go#L81-L139`).
- **Reverse (`Pipeline.RunResponse`):** Traverses the same slice in reverse (`sanitizer -> dlp -> session_fsm -> taint -> ratelimit`), composing `ActionMutate` across stages (stripping hidden Unicode/ANSI before DLP redaction and updating risk/taint state with scrubbed text) (`internal/interceptor/pipeline.go#L156-L202`).

## See also

- [Security Model & Threat Architecture](security-model.md) — trust boundaries, Lethal Trifecta IFC, and cryptographic guarantees.
- [Request lifecycle](request-lifecycle.md) — end-to-end `POST /mcp` sequence and failure matrix.
- [Runtime model](runtime-model.md) — goroutines, lock domains, worker recovery, and shutdown ordering.
- [Discovery sanitization, risk compiler and TOFU](../components/discovery-and-tofu.md) — `tools/list` firewall details.
- [Quickstart](../quickstart.md) — running Outpost v2.1.0 from a release install or source checkout.
