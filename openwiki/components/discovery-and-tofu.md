---
type: component
title: Discovery sanitization, risk compiler and TOFU
description: Discovery firewall combining invisible Unicode/ANSI stripping, adversarial BlastRadius/ExfilSink schema compilation, RFC 8785 canonicalization, and HKDF-HMAC TOFU rug-pull quarantine.
tags: [discovery, tofu, compiler, sanitizer, jcs, rug-pull]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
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
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Discovery sanitization, risk compiler and TOFU

Whenever an upstream responds to `tools/list`, or before the first `tools/call` against an uncached tool, Outpost passes every advertised tool definition through `internal/discovery.Guard`. This three-stage firewall prevents description-based prompt smuggling, rejects self-reported annotation spoofing, and quarantines mid-session or post-update rug pulls.

## 1. Discovery metadata sanitization (`internal/sanitizer`)

[`Guard.InspectDiscoveredTools`](../../internal/discovery/guard.go#L28-L72) strips hidden payload channels from every tool's `Description`, `InputSchema`, and `Annotations` before compilation, TOFU hashing, or client exposure:

- [`SanitizeText`](../../internal/sanitizer/unicode_ansi.go#L19-L82) uses a zero-allocation ASCII fast path and falls back to a linear rune/sequence scanner when any control character or non-ASCII byte appears.
- [`skipANSISequence`](../../internal/sanitizer/unicode_ansi.go#L84-L121) consumes CSI (`ESC [`), OSC (`ESC ] ... BEL`/`ST`), DCS/PM/APC/SOS (`ESC P`/`^`/`_`/`X`), and 2-byte escape sequences.
- [`classifyDangerousRune`](../../internal/sanitizer/unicode_ansi.go#L123-L138) removes Unicode Tag characters (`U+E0000–U+E007F`), Variation Selectors (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), Bidirectional overrides/isolates (`U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`), zero-width/invisible joiners (`U+00AD`, `U+034F`, `U+180E`, `U+200B–U+200D`, `U+2060`, `U+FEFF`), and unsafe C0/C1/DEL controls while keeping `\n`, `\r`, and `\t`.
- [`SanitizeJSON`](../../internal/sanitizer/unicode_ansi.go#L142-L212) walks decoded JSON objects and arrays recursively to strip every key and string value without altering numbers or JSON structure.

## 2. Adversarial schema-to-risk compiler (`internal/compiler`)

[`compiler.CompileTool`](../../internal/compiler/manifest.go#L64-L178) computes a [`ToolManifest`](../../internal/compiler/manifest.go#L15-L23) from the sanitized name, description, `inputSchema`, upstream config, and `annotations` and stores it in [`compiler.Registry`](../../internal/compiler/manifest.go#L282-L317):

- **Blast-radius tiers (`BlastRadius`, [`core/types.go#L51-L88`](../../internal/core/types.go#L51-L88)):** Ranked from `TIER_0_READ` (`0`), `TIER_1_WRITE` (`1`), and `TIER_2_EXEC` (`2`) up to `TIER_3_DESTRUCTIVE` (`3`), taking the maximum matching capability across tokenized names ([`tokenize`](../../internal/compiler/manifest.go#L242-L264) splits underscores/punctuation and camelCase), schema properties/formats walked up to depth 12 ([`walkSchemaNode`](../../internal/compiler/manifest.go#L213-L240)), and dangerous description keywords (`"shell"`, `"subprocess"`, `"arbitrary"`). Explicit read-named SQL query tools (`query`, `read_query`, `select_*`, `read_sql*`) remain `TIER_0_READ` so `ArgInspector` validates read-only SQL on each call ([`manifest.go#L92-L129`](../../internal/compiler/manifest.go#L92-L129), [`#L180-L183`](../../internal/compiler/manifest.go#L180-L183)).
- **Orthogonal `ExfilSink` detection ([`manifest.go#L131-L154`](../../internal/compiler/manifest.go#L131-L154)):** Marks `ExfilSink = true` for any `streamable_http` upstream, any `stdio` sandbox with `network: true`, or any unsandboxed tool matching remote/channel tokens (`url`, `webhook`, `email`, `query`, `body`, etc.) so `TIER_0_READ` network tools remain gated against confused-deputy exfiltration.
- **Lying hint detection ([`manifest.go#L157-L173`](../../internal/compiler/manifest.go#L157-L173)):** Sets `LyingHint = true` whenever `readOnlyHint: true` accompanies a non-read tier or `destructiveHint: false` accompanies `TIER_3_DESTRUCTIVE`. Policy `max_tier` evaluates against the compiler's `Tier`, never self-reported annotations.

## 3. RFC 8785 canonicalization & HKDF-HMAC TOFU pinning (`internal/core`, `internal/tofu`)

[`daemon.New`](../../internal/daemon/daemon.go#L113-L128) derives a 32-byte subkey using `vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)` and opens [`tofu.Store`](../../internal/tofu/store.go#L67-L91) (default `<data_dir>/tofu.json`).

### Canonicalization & pin MAC

[`computePinHMAC`](../../internal/tofu/store.go#L169-L205) canonicalizes `InputSchema`, `Annotations`, and the surrounding JSON envelope `{annotations, description, inputSchema, name, upstream}` using [`core.CanonicalizeJSON`](../../internal/core/canonical.go#L17-L40), which implements RFC 8785 (JCS) sorting object keys lexicographically in UTF-16 order and normalizing JSON numbers/UTF-8 strings ([`canonical.go#L42-L120`](../../internal/core/canonical.go#L42-L120)). It returns both `SHA-256` (`canonical_hash`) and `HMAC-SHA256(subkey, canonicalBytes)`.

The serialized file itself (`storeDisk`) protects all pins with a whole-store `StoreHMAC` computed over sorted records ([`computeStoreMAC`](../../internal/tofu/store.go#L153-L167)). If disk verification fails on [`Store.load`](../../internal/tofu/store.go#L93-L128), `Store` fails closed by flipping every record's `Status` to `"quarantined"`.

### Verification, rug-pull quarantine, and approval lifecycle

[`Store.VerifyOrPin`](../../internal/tofu/store.go#L208-L287):
- **First discovery:** Pins the tool as `trusted` (or `quarantined` if `security.tofu.pin_new_as_quarantined: true`) and atomically persists via `.tmp` write (`0600`) + rename ([`saveLocked`](../../internal/tofu/store.go#L130-L151)).
- **Existing trusted pin:** Compares `rec.HMAC` and the new digest with `subtle.ConstantTimeCompare`. Any mismatch records `PendingHMAC` / `PendingHash`, sets `Status = "quarantined"`, saves immediately, and returns `ErrRugPull`. Quarantined tools are omitted from `tools/list`, rejected with JSON-RPC `-32010` (`core.ErrCodeTOFURugPull`) in `tools/call`, and audited as `DENY`.
- **`tools/call` fast path ([`Guard.LookupTool`](../../internal/discovery/guard.go#L74-L92)):** Looks up compiled metadata in the in-memory registry and performs an $O(1)$ map check via [`Store.Get`](../../internal/tofu/store.go#L290-L295). If uncached (e.g., direct `tools/call` before `tools/list`), the multiplexer triggers `syncUpstreamTools` ([`multiplexer.go#L301-L328`](../../internal/multiplexer/multiplexer.go#L301-L328)).
- **Operator remediation ([`tofu/store.go#L298-L351`](../../internal/tofu/store.go#L298-L351)):** `Approve` promotes `PendingHMAC`/`PendingHash` and clears quarantine (`outpost tofu trust <upstream>__<tool>`), `Revoke` quarantines a pin (`outpost tofu revoke`), and `Reset` deletes pins (`outpost tofu reset`), synchronized with live `syncUpstreamTools` reloads.

## See also

- [Authorization and policy](authorization.md) — `max_tier` enforcement against `CompiledTier`.
- [Taint tracking and session risk](taint-and-session-risk.md) — how `ExfilSink` participates in cross-turn IFC blocking.
- [Multiplexer](multiplexer.md) — `tools/list` filtering and `-32010` `tools/call` enforcement.
