---
type: security
title: Human oversight, audit, and preflight
description: HITL yield-and-resume approvals with TOTP, the Ed25519 hash-chained audit trail, and doctor/preflight static auditing with strict boot.
tags: [security, hitl, totp, audit, preflight]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-1bafc7f6eefa556149fdde20
    resource: repo://internal/audit/doc.go
  - id: openwiki-source-d5ab79206fb63871fee698fe
    resource: repo://internal/hitl/doc.go
  - id: openwiki-source-217ae936288f790bdcd15d17
    resource: repo://internal/preflight/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Human oversight, audit, and preflight

Three mechanisms close the loop: a human decides borderline calls, the audit trail proves what happened, and preflight stops dangerous configuration before anything boots. Errors: `-32013` (HITL), preflight CRITICAL/HIGH findings, `audit verify` failures.

## HITL yield-and-resume (`security.hitl`)

Config: `timeout` (default 120 s), `notify_desktop` (shells `notify-send` when present), `require_totp_for_destructive` (starter true).

When the pipeline latches `SUSPEND`, the multiplexer blocks in `Gate.WaitApproval`:

```mermaid
sequenceDiagram
    participant Agent
    participant Mux as Multiplexer
    participant Gate as HITL Gate
    participant Op as Operator (CLI / Web UI)
    participant Up as Upstream MCP

    Agent->>Mux: tools/call
    Mux->>Gate: WaitApproval (SUSPEND)
    Gate->>Gate: DLP-scrub args & record SUSPEND audit
    Gate-->>Op: Pending approval apr_<12hex> (+ optional notify-send)
    Op->>Gate: allow (+ 6-digit TOTP if TIER_3) / deny
    alt approved within timeout
        Gate-->>Mux: resume
        Mux->>Up: dispatch unprefixed tool call
        Up-->>Agent: scrubbed response
    else denied, timeout, or disconnect
        Gate-->>Mux: reject (-32013)
        Mux-->>Agent: JSON-RPC error (-32013)
    end
```

1. Pre-cancelled contexts short-circuit before any registration, audit, or notification.
2. Arguments and reason are DLP-scrubbed; arguments truncate at 1024 bytes on a UTF-8 boundary for display.
3. A `SUSPEND` audit event is recorded and a pending approval (`apr_<12hex>`, cap **256** — beyond it the gate fails closed) is registered, visible via `outpost approval ls` / UI.
4. The call waits for operator decision, timeout, or caller disconnect — timeout/cancel fail closed with `-32013`.

**TOTP:** approving a `TIER_3_DESTRUCTIVE` call when `require_totp_for_destructive` is set requires a 6-digit RFC 6238 SHA-1 code verified against the vault seed (`__outpost_totp_secret`, provisioned by `outpost approval totp init`) with ±1-step skew and **single-use replay protection**. Denying never requires TOTP. Triggers for suspension include `ask` rules, Lethal-Trifecta/elevated sessions, and semantic-taint similarity.

## Tamper-evident audit (`observability.audit_log`, `security.audit_sign`)

Every verdict, approval decision, and egress block is appended as JSONL by a single background writer goroutine:

- `Seq` 1-based monotonic; `PrevHash` links to the previous entry (genesis = 64 zeros); `Hash = SHA-256("<seq>:<prev>:<RFC8785 canonical JSON>")` with timestamp normalized and hash/sig cleared; `Sig` is hex Ed25519 over the hex hash.
- `outpost audit verify` re-checks the whole contiguous chain offline under `audit.pub` (line cap 4 MiB). Across restarts the logger preloads the ring (last 100) and recovers `(lastSeq, lastHash)`; with signing on it strictly re-verifies existing entries and **refuses** (rather than resetting) a broken chain.
- Delivery is non-blocking best-effort: a 256-entry queue drops when full or after close, and subscribers drop frames at 64 queued events — audit is evidence, not a synchronous dependency of the data path.
> [!WARNING]
> **Single-writer & crash semantics:** Audit writes use `os.File.Write` without `fsync` (a crash can lose the unflushed tail; signing/write failures skip the entry so the chain never contains partial records). Only one daemon may own a given `audit.jsonl` file at a time, and rotating `audit.key` without rotating `audit.jsonl` breaks verification continuity.

## Preflight / `doctor` (`security.strict_audit_boot`, `accepted_risks`)

`preflight.CheckConfig` statically audits `outpost.yaml` (and `mcp.json` via `doctor --mcp-json`) before any upstream spawns:

- **CRITICAL** — invalid upstream names, plaintext secrets (known prefixes, entropy), reserved-name `secret://` refs, unsandboxed stdio, toxic shell/interpreter + unrestricted network, broad/sensitive `rw_binds` (including vault/key/audit/TOFU paths). Blocks boot under `strict_audit_boot`; fails `doctor` (and `--strict` also fails HIGH).
- **HIGH** — non-loopback ingress without `allowed_hosts`, `allow`-default policies, unproxied client stdio configs.
- **WARN** — audit signing disabled.

Waivers are exact `(code, target)` pairs with a mandatory non-empty `reason` (no wildcards) and stay visible in reports; **hard invariants can never be waived**: invalid upstream names, reserved secret references, plaintext secrets. Scope limits: HTTP TLS posture and seccomp/Landlock toggles are not audited by `CheckConfig`, path checks are lexical (no symlink resolution), and unparseable `listen` strings bypass the loopback-ingress check — complements, not replacements, for the runtime controls in the other security pages.

`doctor` additionally checks the host (`bwrap` presence, Landlock ABI), key/vault file permissions, audit keys, and detector model state, and is the first command to run on any new or edited configuration.
