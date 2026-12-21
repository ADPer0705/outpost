---
type: security
title: Tool trust and input inspection
description: Discovery sanitization, adversarial blast-radius compilation, TOFU rug-pull pinning, and recursive argument inspection.
tags: [security, tofu, discovery, compiler, inspector, sanitizer]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-79f8065b83688276517138e6
    resource: repo://internal/compiler/doc.go
  - id: openwiki-source-2b4fb2978a782aa4f1da4fa4
    resource: repo://internal/compiler/manifest.go
  - id: openwiki-source-ced9e878f20b7bee2e112c76
    resource: repo://internal/discovery/doc.go
  - id: openwiki-source-814588c2ae4bd993937e2e25
    resource: repo://internal/inspector/doc.go
  - id: openwiki-source-0395919edd6011dc03d4ede4
    resource: repo://internal/inspector/unwrap.go
  - id: openwiki-source-eb0ee13e34ca410e762ba8f6
    resource: repo://internal/sanitizer/doc.go
  - id: openwiki-source-764db7664d73ea94cd28da90
    resource: repo://internal/tofu/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Tool trust and input inspection

An upstream's tool definitions are attack surface: hidden instructions in descriptions, lying annotations, and silent definition changes (rug-pulls) all aim at the agent. This page covers how Outpost sanitizes, compiles, pins, and — per call — inspects. Errors: `-32010` (TOFU), `-32011` (argument inspection).

## Sanitization first (`internal/sanitizer`)

Nothing reaches compilation, pinning, or the LLM unsanitised. The sanitizer strips in one linear pass: Unicode Tags (`U+E0000–E007F`), variation selectors, bidi controls, zero-width/format chars, C0/C1/DEL controls, ANSI escape sequences (CSI/OSC/DCS/PM/APC/SOS/Fe/bare ESC), and invalid UTF-8. Clean ASCII fast-paths are allocation-free; JSON sanitization preserves pre-existing clean keys and refuses dirty-key collisions (a spoofed `"role\u200b"` cannot overwrite `"role"`), and fails *open* (returns input unchanged) only on malformed/multi-value JSON. On responses it records `sanitized_count`/`sanitized_kinds` labels that feed session risk.

Discovery applies the same pass to names (CR/LF/TAB stripped), descriptions, schemas, and annotations; empty or colliding names are quarantined and colliding pins revoked. When the detector service is healthy, `internal/daemon` also wires `discovery.Guard.SetInjectionScorer` (default threshold `0.70`) to quarantine tool descriptions exhibiting embedded prompt-injection payloads before LLM ingestion.

## Adversarial compilation (`internal/compiler`)

`CompileTool` runs three orthogonal passes over pre-sanitized metadata:

1. **Tier** — highest-rank-wins across tokenized tool name, JSON Schema property/`format` tokens (schema walk bounded at depth 12, covering `$defs`, combinators, items, conditional subschemas), and selected description keywords. Tokenization splits camelCase/acronym boundaries (`SQLQuery → sql, query`). Read-named SQL tools (`query`, `select_*`, `read_sql*`) stay `TIER_0_READ` so the inspector can enforce read-only SQL per call, while exec tokens (`read_sql_shell`) escalate to `TIER_2_EXEC`.
2. **ExfilSink** — from posture, not the tool's say-so: all `streamable_http` and network-enabled sandboxes are sinks; isolated stdio sandboxes (`enabled && !network`) are not, even with sink tokens; unsandboxed `TIER_2`+ tools always are.
3. **LyingHint** — compiled facts contradict server `readOnlyHint`/`destructiveHint` → risk signal (+25 session risk downstream).

Results live in an ephemeral in-memory `Registry` (per upstream/tool, cloned on read/write), invalidated on `tools/list_changed` and reload.

## TOFU pinning (`security.tofu`, `-32010`)

The canonical envelope `{annotations, description, inputSchema, name, upstream}` is RFC 8785-JCS canonicalised, SHA-256 hashed, and HMAC-SHA256'd with an HKDF subkey (`outpost-tofu-hmac-v2`) derived from the vault master key. On disk the whole store carries its own `StoreHMAC` over all records; a failed store HMAC marks it tampered, quarantines every pin in memory, and preserves the file for forensics.

Lifecycle: first sight pins `trusted` (or `quarantined` with `pin_new_as_quarantined`); any non-trusted existing pin fails closed. A mutation of a trusted pin transitions it to `quarantined` with pending hash/HMAC retained for operator `approve` (`tofu trust`), `revoke` (`tofu quarantine`), or `reset`. Persistence is atomic (`0600` temp → fsync → rename, flock, rollback-on-failure in memory — except rug-pull quarantines, which stay failed-closed in memory even if the write fails). Default store: `<dir(audit_log)>/tofu.json`; disable with `security.tofu.enabled: false` (not recommended).

## Argument inspection (`-32011`)

`ArgInspector` runs after policy, consuming the compiled tier and per-upstream sandbox posture read live from config:

- **Recursive unwrapping** — deterministic traversal to depth 16 / 1024 leaves; per string leaf up to 2 BFS decode passes over fullwidth folding, URL, HTML entities, Base64 (all encodings), hex, and nested JSON. Decoded candidates (≤64 KiB) must be valid UTF-8 and ≥85 % printable. The same unwrapper feeds taint and DLP, so all stages judge the same variants.
- **Checks per variant, in order:** NUL bytes (always block); path safety (`file://`, `..` segments checked pre-clean, sensitive fragments incl. `~/.ssh`, `/etc/shadow`, vault/key filenames, symlink-resolved sandbox bind escapes); URL/SSRF safety (bad schemes, missing hosts, cloud-metadata and private/CGNAT/link-local targets); read-only SQL enforcement on `TIER_0_READ` SQL tools (writes/DDL blocked after stripping comments and single-/dollar-quoted string literals); shell metacharacter rules by tier/posture.

Any hit denies with `-32011` before upstream contact. The design assumption is adversarial encoding: if a value *can* decode to something dangerous within the bounds, it is treated as dangerous.
