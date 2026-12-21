---
type: reference
title: Package map
description: Responsibility and key entrypoints for every internal package and cmd/outpost, grouped by layer.
tags: [reference, packages, architecture]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-8ebd9fba276aca34b689a67a
    resource: repo://cmd/outpost/doc.go
  - id: openwiki-source-5d3e77d8390c61cdc64013d9
    resource: repo://internal/admin/service.go
  - id: openwiki-source-26b8d16bf1495252d8124854
    resource: repo://internal/core/doc.go
  - id: openwiki-source-a0af64aa69977ee60e3a6979
    resource: repo://internal/daemon/doc.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
  - id: openwiki-source-cc79947e5559fa4024848faa
    resource: repo://internal/transport/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Package map

`cmd/outpost` is the only entrypoint (`main` → `cli.NewRootCmd`). Everything else lives under `internal/`, layered acyclically: leaf packages import no other internal packages, middle packages depend downward, and `daemon` composes. Each package's `doc.go` is the authoritative deep dive linked from its row.

| Package | Responsibility | Key entrypoints |
|---|---|---|
| `core` | Shared vocabulary: lattices, error codes, `CallContext`, RFC 8785 canonicalization | `BlastRadius`, `Sensitivity`, `TrustLevel`, `CanonicalizeJSON` |
| `config` | YAML schema, strict loader, atomic save, XDG paths | `Load`, `Save`, `DefaultConfig`, `Config.Validate` |
| `secrets` | AES-256-GCM vault, master key, HKDF subkeys, `secret://` resolution | `OpenVault`, `ResolveMap/ResolveValue`, `DeriveSubkey` |
| `version` | Build metadata injected via ldflags | `Version`, `Commit`, `String` |
| `audit` | Async signed hash-chained JSONL trail + tail fan-out | `NewSignedLogger`, `VerifyChain`, `Subscribe` |
| `compiler` | Adversarial blast-radius / ExfilSink / lying-hint inference | `CompileTool`, `Registry` |
| `detector` | Pure-Go heuristic + Model2Vec injection scoring and clause embeddings; pinned model pull | `Service.ClassifyInjection`, `EmbedClauses`, `Pull` |
| `discovery` | Sanitize → compile → TOFU-pin guard for `tools/list`/`tools/call` | `Guard.InspectDiscoveredTools`, `LookupTool` |
| `dlp` | Response redaction (vault Aho-Corasick, credential formats, entropy), size cap, request-side secret block, reason scrubber | `Redactor.OnRequest/OnResponse`, `RedactText` |
| `hitl` | Yield-and-resume approval gate + replay-protected TOTP | `Gate.WaitApproval/Decide/List`, `ReplayProtectedVerifier` |
| `ingress` | Hardened Streamable HTTP edge: Host/Origin, bearer auth, strict framing, sessions | `HTTPHandler.Register`, `ValidateHostAndOrigin` |
| `inspector` | Recursive argument unwrapping + path/SSRF/SQL/shell checks | `ArgInspector`, `UnwrapArguments` |
| `interceptor` | Onion pipeline + policy engine contracts | `Pipeline.RunRequest/RunResponse`, `EvaluatePolicyWithTier` |
| `multiplexer` | Request routing, namespacing, discovery orchestration, HITL yield, dispatch | `Multiplexer.HandleMessage` |
| `preflight` | Static config/`mcp.json` analyzer behind `doctor` and strict boot | `CheckConfig`, `HasCritical` |
| `ratelimit` | Token buckets, loop breaker, idempotency cache | `Limiter.OnRequest/OnResponse` |
| `sandbox` | bwrap + seccomp + Landlock + rlimits + egress proxy + shim | `Manager.PrepareCommand`, `RunShim` |
| `sanitizer` | Hidden-Unicode/ANSI stripping for metadata and responses | `SanitizeText`, `SanitizeJSON`, `Interceptor` |
| `session` | Lethal-Trifecta IFC gate + monotonic risk FSM | `Manager.OnRequest/OnResponse`, `Reset` |
| `tofu` | HMAC-authenticated definition pinning + quarantine store | `Store.VerifyOrPin`, `Approve`, `Revoke` |
| `transport` | stdio + Streamable HTTP transports, SSRF SafeDialer, TLS/mTLS | `StdioTransport`, `StreamableHTTPTransport`, `NewSafeDialer` |
| `broker` | RFC 8707/8693 OAuth 2.1 token minting/caching for HTTP upstreams | `Manager.GetToken`, `HeaderProvider` |
| `supervisor` | Upstream lifecycle: eager/on-demand start, idle reap, backoff circuit-breaker | `Supervisor.GetTransport`, `Reload`, `Snapshot` |
| `taint` | Two-tier cross-turn IFC: entities/Base64/Salami/Winnowing + semantic MaxSim | `Store.OnRequest/OnResponse` |
| `control` | UDS `/v1/*` API server+client and shared view types | `Server`, `Client`, `Controller` |
| `admin` | Shared operator service (config/vault/TOFU/doctor/model/access) used by both CLI and UI | `Service` (all mutations route here) |
| `ui` | Loopback Web UI server: bootstrap/session/CSRF auth, `/api/*`, SPA serving | `NewServer`, `SessionManager` |
| `cli` | Cobra command tree, JSON contract, mutation orchestration | `NewRootCmd` |
| `daemon` | Composition root: wiring, listeners, lifecycle, reload | `New`, `Daemon.Run`, `Reload` |
| `web/` *(top-level)* | Embedded React 19 + TypeScript + Vite Web UI console (fallback stub when unbuilt) | `web.DistFS`, `web/embed.go` |

## Dependency rules of thumb

- New security stages slot into `interceptor.Pipeline` via `daemon.New` — order is security-significant.
- Cross-package hooks use consumer-side interfaces (e.g. `multiplexer.ToolGuard`, `transport.HeaderProvider`/`SandboxHook`) to avoid cycles; `daemon` wires the concrete implementations.
- Anything reachable from both CLI and Web UI belongs in `admin.Service`, not in either frontend.
- Package-level deep dives: start from the row's `doc.go`, then the owning `security/` page in this wiki.
