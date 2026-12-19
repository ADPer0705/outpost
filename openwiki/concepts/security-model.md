---
type: concept
title: Security model
description: Outpost threat model, trust boundaries, fail-closed principles, layered defenses, and the information-flow lattice behind taint and session risk.
tags: [security, threat-model, ifc, zero-trust]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-8fd0fd608dc5f7869ae35b4a
    resource: repo://internal/interceptor/doc.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-2a54776da7eed685839482f1
    resource: repo://internal/session/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Security model

Outpost exists because MCP has a structural trust problem: an LLM agent is persuaded by text, and tools are servers that can lie about what they do. Outpost therefore treats **every upstream as potentially malicious, every tool annotation as a claim to verify, and every response as untrusted input to the agent**. This page is the map; the `security/` pages are the mechanisms.

## Actors and assets

| Actor | Capability | Outpost's stance |
|---|---|---|
| Agent / MCP client | Calls tools, ingests results | Authenticated by bearer token; least-privilege policy profile |
| Upstream MCP server (local stdio or remote HTTP) | Returns tool definitions and results; runs code or serves data | Untrusted until compiled, pinned, and sandboxed; never allowed to initiate RPCs back |
| Prompt-injection payload (inside tool output) | Tries to steer the agent into exfiltrating or destructive calls | Sanitized, scored, taint-tracked across turns |
| Network attacker / DNS rebinding | Reaches `POST /mcp` from a browser or spoofed host | `Host`/`Origin` checks, body limits, strict framing |
| Local operator | Runs CLI/UI/control socket | Fully trusted plane — socket permissions are the boundary |
| Credential thief | Reads config, process lists, logs, responses | Vault encryption, no bearer passthrough, DLP redaction, `/proc` hygiene |

Assets worth protecting, in order: vault secrets and upstream credentials, the host filesystem reachable through tools, the integrity of tool definitions (rug-pull risk), the agent's context (injection risk), and the audit trail itself.

## Principles

1. **Fail closed.** Unknown clients, undefined policy profiles, invalid `max_tier`, unmatched rules, missing compiled tiers, full approval queues, and unhandled pipeline actions all deny. Defaults lean safe: a non-loopback listener without `allowed_hosts`, an `allow`-default policy, or unsandboxed stdio are preflight findings — critical ones block boot under `security.strict_audit_boot`.
2. **Never trust annotations.** Blast radius is compiled from name/schema/description and transport posture, not from the server's `readOnlyHint`; disagreement raises `lying_hint` and adds session risk.
3. **No silent mutation.** Tool definitions are TOFU-pinned; a changed definition quarantines instead of silently executing under new semantics.
4. **No credential passthrough.** Inbound client tokens never reach upstreams. Outbound credentials are minted per upstream (OAuth brokering) or injected from the vault at launch.
5. **Evidence by default.** Verdicts land in a hash-chained, Ed25519-signed audit log verifiable offline.

## Defense in depth, outermost to innermost

| Layer | Stops | Page |
|---|---|---|
| Pre-boot `doctor`/preflight | Plaintext secrets, unsandboxed stdio, toxic shell+network combos, broad binds | [Human oversight, audit, and preflight](../security/human-oversight-audit-and-preflight.md) |
| Ingress hardening | DNS rebinding, oversized/batch frames, session hijack | [HTTP API](../reference/http-api.md) |
| IAM + policy | Unauthenticated or over-privileged clients | [Identity and access](../security/identity-and-access.md) |
| Discovery sanitization + compilation + TOFU | Hidden-Unicode smuggling, lying annotations, rug-pulls | [Tool trust and input inspection](../security/tool-trust-and-input-inspection.md) |
| Argument inspection | Traversal, SSRF/metadata URIs, writable SQL, shell injection (after recursive decoding) | [Tool trust and input inspection](../security/tool-trust-and-input-inspection.md) |
| Taint + session FSM | Cross-turn exfiltration, Lethal Trifecta completion | [DLP, taint, and session risk](../security/dlp-taint-and-session-risk.md) |
| DLP | Secret leakage in responses and error reasons | [DLP, taint, and session risk](../security/dlp-taint-and-session-risk.md) |
| Sandbox + egress | Compromised stdio servers reaching the host or network | [Sandbox, network, and runtime limits](../security/sandbox-network-and-runtime-limits.md) |
| HITL + TOTP | Destructive or high-risk calls executing without a human | [Human oversight, audit, and preflight](../security/human-oversight-audit-and-preflight.md) |

## The information-flow lattice

Two labeled axes drive the cross-turn defenses:

- **Sensitivity** (confidentiality): `PUBLIC < INTERNAL < CONFIDENTIAL < SECRET` — what an upstream may read.
- **Trust** (integrity): `TRUSTED > SEMI_TRUSTED > UNTRUSTED` — how much its output is believed.

A tool's **blast radius** (`TIER_0_READ`, `TIER_1_WRITE`, `TIER_2_EXEC`, `TIER_3_DESTRUCTIVE`) says what it can do; `ExfilSink` says whether its inputs can leave the machine. Session risk only ever increases (`CLEAN -> ELEVATED -> QUARANTINE`, thresholds 30/70) and resets only explicitly or after 30 minutes idle — so a session that has read `CONFIDENTIAL` or `SECRET` data from an untrusted source and then tries to call a write/exfil tool hits the Lethal Trifecta gate: suspend for approval when elevated, deny when quarantined.

```mermaid
flowchart LR
    U["Untrusted Input Ingested"] --> Check{"Lethal Trifecta Gate"}
    S["CONFIDENTIAL/SECRET Read"] --> Check
    T["ExfilSink or TIER_2_EXEC+ Call"] --> Check
    Check -->|"all 3 true"| Suspend["SUSPEND -> HITL Approval"]
    Check -->|"otherwise"| Risk{"Session Risk FSM"}
    Risk -->|"CLEAN (risk < 30)"| Allow["Proceed to Pipeline"]
    Risk -->|"ELEVATED (30-69) write/exfil"| Suspend
    Risk -->|"QUARANTINE (risk >= 70) write/exfil"| Deny["DENY (-32001)"]
```

## Scope and non-goals

Outpost implements `initialize`, `ping`, `tools/list`, `tools/call` over hardened Streamable HTTP `POST /mcp` (plus `/healthz`). By design it does **not** implement prompts, resources/templates, completions, `GET /mcp` SSE streaming (405), downstream stdio ingress, upstream sampling/elicitation forwarding, downstream OAuth/dynamic client registration, WASM transports, or a Prometheus `/metrics` endpoint. The gateway advertises only the `tools` capability with `listChanged: false`. The local control socket and loopback UI are operator planes, not remote-administration features — do not expose them beyond the host.
