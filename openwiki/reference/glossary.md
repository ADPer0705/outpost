---
type: reference
title: Glossary
description: Plain-language definitions of Outpost and MCP security terms used across the wiki.
tags: [reference, glossary]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-79f8065b83688276517138e6
    resource: repo://internal/compiler/doc.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-2a54776da7eed685839482f1
    resource: repo://internal/session/doc.go
  - id: openwiki-source-eed24f57a4c29b4e7d056d53
    resource: repo://internal/taint/doc.go
  - id: openwiki-source-764db7664d73ea94cd28da90
    resource: repo://internal/tofu/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Glossary

**Blast radius (`TIER_0_READ`…`TIER_3_DESTRUCTIVE`)** — Outpost's verified capability tier for a tool, compiled from its name/schema/description and upstream posture rather than the server's own annotations. Policies cap it via `max_tier`.

**Compiler** — The discovery-time stage (`internal/compiler`) that assigns blast radius, `ExfilSink`, and `lying_hint` to each tool.

**Control plane** — The Unix-socket HTTP API (`/v1/*` on `admin.sock`) the CLI uses to operate a running daemon. See [Control plane API](control-plane-api.md).

**Data plane** — Authenticated MCP traffic on `POST /mcp` between agents and upstreams.

**DLP (Data Loss Prevention)** — Outbound inspection that blocks secret-bearing arguments toward untrusted sinks and redacts secrets/credential formats/high-entropy strings from responses and error reasons. See [DLP, taint, and session risk](../security/dlp-taint-and-session-risk.md).

**ExfilSink** — A tool whose inputs can leave the machine (networked HTTP upstreams, network-enabled sandboxes, write/exec-capable tools). Every `streamable_http` upstream's tools are sinks.

**Fail closed** — Deny on uncertainty: unknown client, undefined profile, invalid cap, unhandled verdict, full queue. The default everywhere.

**HITL** — Human-in-the-loop: suspended calls (`SUSPEND`) wait for an operator `allow`/`deny`, with TOTP required for destructive tiers.

**IFC (Information Flow Control)** — Labeling data by sensitivity (`PUBLIC<INTERNAL<CONFIDENTIAL<SECRET`) and sources by trust (`TRUSTED>SEMI_TRUSTED>UNTRUSTED`) and denying flows that would move sensitive data to untrusted sinks.

**Lethal Trifecta** — The dangerous combination of (1) private/context data access, (2) untrusted input ingestion, and (3) an exfiltration-capable call. The session FSM gates exactly this combination.

**Lying hint** — A risk signal raised when a server's `readOnlyHint`/`destructiveHint` annotations disagree with the compiled tier.

**MaxSim** — Asymmetric clause-window cosine similarity used by Tier-2 semantic taint: ≥0.80 suspends for approval, ≥0.88 blocks.

**Onion pipeline** — The ordered interceptor chain run forward on requests and in reverse on responses (`rateLimit → policy → inspector → taint → sessionFSM → dlp → sanitizer`).

**Rug-pull** — An upstream silently changing a tool's definition after it was trusted. TOFU pinning quarantines the change for operator review.

**SafeDialer** — The DNS-pinning, SSRF-blocking dialer used for HTTP upstreams, OAuth token calls, and the egress proxy.

**Salami drip** — Exfiltration by many small chunks: taint keeps per-upstream cumulative sink buffers so dripped fragments reassemble into a detectable whole.

**Secret reference (`secret://name`)** — A config value resolved from the encrypted vault at the point of use, exactly or inline (`Bearer secret://token`).

**Session risk FSM** — Monotonic `CLEAN → ELEVATED → QUARANTINE` scoring per `(client, session)`; elevated suspends risky calls, quarantine denies them.

**Taint** — Cross-turn tracking of sensitive entities, shingles, and embeddings from responses, matched against later call arguments.

**TOFU (Trust On First Use)** — Pinning a tool's canonical definition (RFC 8785 + HMAC-SHA256) at first sight so later mutations are detectable.

**Upstream** — A local stdio process or remote Streamable-HTTP MCP server that Outpost supervises and fronts. Tools surface as `<upstream>__<tool>`.

**Winnowing** — Deterministic fingerprinting of response text into shingles; ≥2 matches (or ≥1 from SECRET data) blocks the sink call.
