---
type: component
title: Discovery Sanitization, Risk Compiler and TOFU
description: Discovery firewall combining invisible Unicode/ANSI stripping, tool-name collision quarantine, adversarial BlastRadius/ExfilSink schema compilation, RFC 8785 canonicalization, and HKDF-HMAC TOFU rug-pull quarantine.
tags: [discovery, tofu, compiler, sanitizer, jcs, rug-pull]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-2b4fb2978a782aa4f1da4fa4
    resource: repo://internal/compiler/manifest.go
  - id: openwiki-source-777b30da1c1669b06ec8b7ba
    resource: repo://internal/core/canonical.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-90d7026d2e976e7cafeba0f7
    resource: repo://internal/discovery/guard.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-5f29f81169e72febc87e4a20
    resource: repo://internal/sanitizer/unicode_ansi.go
  - id: openwiki-source-7ecb1b8afbe71e927a09eab4
    resource: repo://internal/tofu/store.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Discovery Sanitization, Risk Compiler and TOFU

Whenever an upstream responds to `tools/list`, or before the first `tools/call` against an uncached tool, Outpost passes every advertised tool definition through `internal/discovery.Guard`. This three-stage firewall prevents description-based prompt smuggling, quarantines post-sanitization name collisions, rejects self-reported annotation spoofing, and quarantines mid-session or post-update rug pulls.

## 1. Discovery metadata sanitization (`internal/sanitizer`, `internal/discovery`)

[`Guard.InspectDiscoveredTools`](../../internal/discovery/guard.go#L56-L140) strips hidden payload channels from every tool's `Name` (also stripping `\r`, `\n`, and `\t`), `Description`, `InputSchema`, and `Annotations` before compilation, TOFU hashing, or client exposure. If two tools collapse to the same name after sanitization, the colliding tool is quarantined (`"colliding tool name after sanitization"`) and its TOFU pin is revoked:

- [`SanitizeText`](../../internal/sanitizer/unicode_ansi.go#L28-L100) uses a zero-allocation ASCII fast path and falls back to a linear rune/sequence scanner when any control character or non-ASCII byte appears.
- [`skipANSISequence`](../../internal/sanitizer/unicode_ansi.go#L102-L139) consumes CSI (`ESC [`), OSC (`ESC ] ... BEL`/`ST`), DCS/PM/APC/SOS (`ESC P`/`^`/`_`/`X`), Fe escapes, and bare `ESC` bytes.
- [`classifyDangerousRune`](../../internal/sanitizer/unicode_ansi.go#L141-L162) removes Unicode Tag characters (`U+E0000–U+E007F`), Variation Selectors (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), Bidirectional overrides/isolates (`U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`), zero-width/invisible joiners (`U+00AD`, `U+034F`, `U+180E`, `U+200B–U+200D`, `U+2060–U+2064`, `U+FEFF`), and unsafe C0/C1/DEL controls while keeping `\n`, `\r`, and `\t`.
- [`SanitizeJSON`](../../internal/sanitizer/unicode_ansi.go#L168-L211) walks decoded JSON objects and arrays recursively to strip every key and string value without altering numbers or JSON structure, preserving clean keys against dirty-key collisions.

## 2. Adversarial schema-to-risk compiler (`internal/compiler`)

[`compiler.CompileTool`](../../internal/compiler/manifest.go#L145-L265) computes a [`ToolManifest`](../../internal/compiler/manifest.go#L31-L48) from the sanitized name, description, `inputSchema`, upstream config, and `annotations` and stores it in `compiler.Registry`:

- **Blast-radius tiers (`BlastRadius`, [`core/types.go#L69-L110`](../../internal/core/types.go#L69-L110)):** Ranked from `TIER_0_READ` (`0`), `TIER_1_WRITE` (`1`), and `TIER_2_EXEC` (`2`) up to `TIER_3_DESTRUCTIVE` (`3`), taking the maximum matching capability across tokenized names, schema properties/formats walked up to depth 12, and dangerous description keywords (`"shell"`, `"subprocess"`, `"arbitrary"`, `"bash"`, `"eval"`, `"exec"` -> `TIER_2_EXEC`; `"irreversible"`, `"permanently"`, `"wipe"`, `"destroy"` -> `TIER_3_DESTRUCTIVE`). Explicit read-named SQL query tools (`query`, `read_query`, `select_*`, `read_sql*`) remain `TIER_0_READ` so `ArgInspector` validates read-only SQL on each call ([`manifest.go#L173-L202`](../../internal/compiler/manifest.go#L173-L202)).
- **Orthogonal `ExfilSink` detection ([`manifest.go#L219-L243`](../../internal/compiler/manifest.go#L219-L243)):** Marks `ExfilSink = true` for any `streamable_http` upstream, any `stdio` sandbox with `network: true`, any unsandboxed tool with `Tier >= TIER_2_EXEC`, or any lower-tier unsandboxed tool matching remote/channel `sinkTokens` (`url`, `webhook`, `email`, `query`, `body`, etc.) so `TIER_0_READ` network tools remain gated against confused-deputy exfiltration.
- **Lying hint detection ([`manifest.go#L246-L265`](../../internal/compiler/manifest.go#L246-L265)):** Sets `LyingHint = true` whenever `readOnlyHint: true` accompanies a non-read tier or `destructiveHint: false` accompanies `TIER_3_DESTRUCTIVE`. Policy `max_tier` evaluates against the compiler's `Tier`, never self-reported annotations.

## 3. RFC 8785 canonicalization & HKDF-HMAC TOFU pinning (`internal/core`, `internal/tofu`)

[`daemon.New`](../../internal/daemon/daemon.go#L174-L190) derives a 32-byte subkey using `vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)` and opens [`tofu.Store`](../../internal/tofu/store.go#L132-L150) (default `<data_dir>/tofu.json`).

### Canonicalization & pin MAC

[`computePinHMAC`](../../internal/tofu/store.go#L290-L338) canonicalizes `InputSchema`, `Annotations`, and the surrounding JSON envelope `{annotations, description, inputSchema, name, upstream}` using [`core.CanonicalizeJSON`](../../internal/core/canonical.go#L17-L120), which implements RFC 8785 (JCS) sorting object keys lexicographically in UTF-16 order and normalizing JSON numbers/UTF-8 strings. It returns both `SHA-256` (`canonical_hash`) and `HMAC-SHA256(subkey, canonicalBytes)`.

The serialized file itself (`storeDisk`) protects all pins with a whole-store `StoreHMAC` computed over sorted records ([`computeStoreMAC`](../../internal/tofu/store.go#L272-L288)). If disk verification fails on [`loadLocked`](../../internal/tofu/store.go#L180-L218), `Store` fails closed by flipping every record's `Status` to `"quarantined"`.

### Verification, rug-pull quarantine, and approval lifecycle

[`Store.VerifyOrPin`](../../internal/tofu/store.go#L340-L460):
- **First discovery:** Pins the tool as `trusted` (or `quarantined` if `security.tofu.pin_new_as_quarantined: true`) and atomically persists via `.tmp` write (`0600`) + rename under `flock` ([`saveLocked`](../../internal/tofu/store.go#L220-L270)).
- **Existing trusted pin:** Compares `rec.HMAC` and the new digest with `subtle.ConstantTimeCompare`. Any mismatch records `PendingHMAC` / `PendingHash`, sets `Status = "quarantined"`, saves immediately, and returns `ErrRugPull`. Quarantined tools are omitted from `tools/list`, rejected with JSON-RPC `-32010` (`core.ErrCodeTOFURugPull`) in `tools/call`, and audited as `DENY`.
- **`tools/call` fast path ([`Guard.LookupTool`](../../internal/discovery/guard.go#L149-L184)):** Looks up compiled metadata in the in-memory registry and performs an $O(1)$ map check via [`Store.Get`](../../internal/tofu/store.go#L462-L480). If uncached (e.g., direct `tools/call` before `tools/list` or after a TOFU reset), the multiplexer triggers `syncUpstreamTools` ([`multiplexer.go#L439-L475`](../../internal/multiplexer/multiplexer.go#L439-L475)).
- **Operator remediation ([`tofu/store.go#L482-L617`](../../internal/tofu/store.go#L482-L617)):** `Approve` promotes `PendingHMAC`/`PendingHash` and clears quarantine (`outpost tofu trust <upstream>__<tool>`), `Revoke` quarantines a pin (`outpost tofu revoke`), and `Reset` deletes pins (`outpost tofu reset [upstream] [--yes]`), synchronized with live `syncUpstreamTools` reloads.

## See also

- [Authorization and policy](authorization.md) — `max_tier` enforcement against `CompiledTier`.
- [Taint tracking and session risk](taint-and-session-risk.md) — how `ExfilSink` participates in cross-turn IFC blocking.
- [Multiplexer](multiplexer.md) — `tools/list` filtering and `-32010` `tools/call` enforcement.
