---
type: reference
title: Glossary
description: Canonical definitions of Outpost security primitives, MCP protocol terms, IFC and taint mechanisms, kernel containment layers, and cryptographic controls.
tags:
  - glossary
  - terminology
  - reference
  - ifc
  - tofu
  - security
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-2b4fb2978a782aa4f1da4fa4
    resource: repo://internal/compiler/manifest.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-a580ad33d974cffffcd5b6b2
    resource: repo://internal/hitl/totp.go
  - id: openwiki-source-16ae3e95928fe4ce96c46e00
    resource: repo://internal/session/state.go
  - id: openwiki-source-8a1a98d50558fc2de02ff4f1
    resource: repo://internal/taint/semantic.go
  - id: openwiki-source-c113f9ae29354e2a4e42d393
    resource: repo://internal/taint/shingle.go
  - id: openwiki-source-7ecb1b8afbe71e927a09eab4
    resource: repo://internal/tofu/store.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Glossary

Canonical definitions for security primitives, protocol mechanisms, and kernel isolation components used across Outpost v2.1.0.

## Security & Information Flow Control (IFC)

| Term | Definition | Source / Component |
| --- | --- | --- |
| **Asymmetric MaxSim** | Tier-2 semantic exfiltration metric computing `max_{q,d} cos(q, d)` across clause-level embeddings of outbound `ExfilSink` arguments against stored document clauses. | [`taint/semantic.go#L56-L60`](../../internal/taint/semantic.go#L56-L60) |
| **BlastRadius** | Adversarially compiled capability tier assigned to every tool (`TIER_0_READ`, `TIER_1_WRITE`, `TIER_2_EXEC`, `TIER_3_DESTRUCTIVE`), independent of server-supplied annotations. | [`core/types.go#L64-L92`](../../internal/core/types.go#L64-L92) |
| **CompactStream** | Taint normalization pass stripping whitespace, hyphens, underscores, dots, and slashes after fullwidth folding so separator-split Salami exfiltration collapses back to tracked literals. | [`taint/shingle.go#L57-L60`](../../internal/taint/shingle.go#L57-L60) |
| **DecisionAction** | Interceptor verdict (`ALLOW`, `DENY`, `SUSPEND`, `MUTATE`). `DENY` short-circuits forward execution immediately; `SUSPEND` latches across deterministic validators. | [`core/types.go#L26-L39`](../../internal/core/types.go#L26-L39) |
| **DLP (Data Loss Prevention)** | Outbound response filter enforcing `max_response_bytes` (`-32004`) and redacting Vault secrets (Aho-Corasick), regex keys/PEMs/JWTs, and high-entropy strings. | [Inspection and DLP](../components/inspection-and-dlp.md) |
| **ExfilSink** | Orthogonal compiler flag marking unsandboxed tools whose names or schema parameters can transmit data externally (such as `url`, `webhook`, `email`, `query`, `body`). | [`compiler/manifest.go#L38-L112`](../../internal/compiler/manifest.go#L38-L112) |
| **HITL (Human-in-the-Loop)** | Yield-and-resume approval gate pausing `ActionSuspend` calls until an operator runs `outpost approve` or `outpost deny` via `admin.sock`. | [HITL approvals](../components/hitl-approvals.md) |
| **Lethal Trifecta** | High-risk IFC intersection where a session has ingested `UNTRUSTED` input, read `CONFIDENTIAL` or `SECRET` data, and attempts an `ExfilSink` or `TIER_2_EXEC`+ call—triggering `ActionSuspend`. | [`session/state.go#L171-L180`](../../internal/session/state.go#L171-L180) |
| **LyingHint** | Compiler label set when an upstream declares `readOnlyHint: true` on a tool whose name or JSON Schema compiles above `TIER_0_READ`. | [`compiler/manifest.go#L40-L41`](../../internal/compiler/manifest.go#L40-L41) |
| **Sensitivity** | Confidentiality axis of the IFC lattice (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`). | [`core/types.go#L112-L160`](../../internal/core/types.go#L112-L160) |
| **SessionRiskState** | Monotonic saturating risk posture (`CLEAN` `< 30`, `ELEVATED` `30..69`, `QUARANTINE` `>= 70`) tracked per `(client_id, session_id)` key. | [`core/types.go#L191-L202`](../../internal/core/types.go#L191-L202), [`session/state.go#L66-L75`](../../internal/session/state.go#L66-L75) |
| **TrustLevel** | Integrity axis of the IFC lattice (`TRUSTED`, `SEMI_TRUSTED`, `UNTRUSTED`). | [`core/types.go#L162-L189`](../../internal/core/types.go#L162-L189) |

## Cryptography, Integrity & Isolation

| Term | Definition | Source / Component |
| --- | --- | --- |
| **Bubblewrap (`bwrap`)** | Linux unprivileged user-namespace sandbox isolating `stdio` MCP upstreams with `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--cap-drop ALL`, and optional `--unshare-net`. | [Kernel sandbox](../components/sandbox-and-egress.md) |
| **HKDF-SHA256 Subkeys** | Domain-separated keys derived from the `0600` vault master key via `Vault.DeriveSubkey` (e.g., `outpost-tofu-hmac-v2`) without exposing the raw master key. | [`secrets/vault.go#L510-L525`](../../internal/secrets/vault.go#L510-L525) |
| **Landlock** | Linux kernel unprivileged VFS confinement applied inside the sandbox by `/.outpost-exec __sandbox-exec`, restricting reads to `ro_binds` and writes strictly to `rw_binds`, `/tmp`, and `/dev/null`. | [Kernel sandbox](../components/sandbox-and-egress.md) |
| **SafeDialer** | DNS-pinning outbound TCP dialer that blocks loopback (unless `allow_loopback`), RFC 1918, CGNAT, link-local, and cloud metadata (`169.254.0.0/16`) IPs to prevent SSRF and DNS rebinding. | [Transports](../components/transport.md) |
| **Seccomp-BPF** | Classic BPF syscall filter attached via `--seccomp 3` returning `EPERM` on escape/kernel-surface syscalls (`ptrace`, `mount`, `bpf`, `io_uring_setup`, `AF_PACKET`). | [Kernel sandbox](../components/sandbox-and-egress.md) |
| **TOFU (Trust On First Use)** | HMAC-SHA256 pinning over RFC 8785 JCS canonicalized tool definitions; any mutation quarantines the tool (`-32010`) as a potential rug-pull until operator approval (`outpost tofu trust`). | [`tofu/store.go#L23-L120`](../../internal/tofu/store.go#L23-L120) |
| **TOTP (RFC 6238)** | Replay-protected 6-digit SHA-1 one-time password (`±30s` window) stored in the vault under `__outpost_totp_secret` and required when approving `TIER_3_DESTRUCTIVE` calls. | [`hitl/totp.go#L18-L120`](../../internal/hitl/totp.go#L18-L120) |

## Protocol & Runtime

| Term | Definition | Source / Component |
| --- | --- | --- |
| **`<upstream>__<tool>`** | Canonical namespaced tool identifier exposed by `tools/list` and routed by `tools/call`. Upstream names cannot contain `__`. | [Multiplexer](../components/multiplexer.md) |
| **`admin.sock`** | `0600` Unix domain socket serving the `/v1/*` operational control plane (`status`, `upstream`, `approvals`, `tofu`, `session`, `reload`). | [Control plane](../components/control-plane.md) |
| **`secret://`** | URI reference (`secret://<name>`) expanded at runtime from the AES-256-GCM vault into upstream `cmd.Env` or HTTP headers without leaking into `/proc/<pid>/cmdline`. | [`secrets/vault.go#L24-L54`](../../internal/secrets/vault.go#L24-L54) |
| **Streamable HTTP** | MCP transport served on `POST /mcp` (`GET /mcp` returns `405`) with `Host`/`Origin` validation, Bearer auth, and client-bound `Mcp-Session-Id`. | [HTTP API reference](http-api.md) |

## See also

- [Security Model & Threat Architecture](../architecture/security-model.md) — how these primitives combine into defense-in-depth.
- [Error codes](errors.md) — JSON-RPC `-32001`..`-32015` and HTTP status lookup table.
- [CLI reference](cli.md) — operator commands for TOFU, HITL, secrets, sessions, and audit verification.
