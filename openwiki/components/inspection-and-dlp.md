---
type: component
title: Argument Inspection, Rate Limits and DLP
description: Per-tool rate limiting, canonical-argument loop breaking, retry idempotency caching, recursive encoding unwrapping with path/URI/SQL/shell inspection, and outbound Aho-Corasick/regex/entropy DLP.
tags: [ratelimit, idempotency, inspector, unwrapping, dlp, aho-corasick, redaction]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-5fa623ecf932573b9b09725a
    resource: repo://internal/dlp/aho.go
  - id: openwiki-source-10951f3f83a6dfabb946c696
    resource: repo://internal/dlp/redactor.go
  - id: openwiki-source-853d399e79342e565153e3ec
    resource: repo://internal/inspector/args.go
  - id: openwiki-source-0395919edd6011dc03d4ede4
    resource: repo://internal/inspector/unwrap.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-6e8f4534cd26274b5794f0ca
    resource: repo://internal/ratelimit/limiter.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Argument Inspection, Rate Limits and DLP

Outpost enforces deterministic pre-execution abuse/injection controls and post-execution data-loss prevention across three packages integrated directly into [`interceptor.Pipeline`](../components/authorization.md):

1. `internal/ratelimit.Limiter` runs **first** on `OnRequest` and **last** (reverse onion order) on `OnResponse`.
2. `internal/inspector.ArgInspector` recursively decodes and inspects `tools/call` arguments on `OnRequest`.
3. `internal/dlp.Redactor` enforces response size caps and scrubs secrets from responses (and audit/HITL messages) before `sanitizer.Interceptor` delivers output to the client.

## 1. Rate limits, loop breaking, and idempotency (`internal/ratelimit`)

[`Limiter.OnRequest`](../../internal/ratelimit/limiter.go#L142-L260) applies three controls in order whenever `security.rate_limit.enabled` (default `true`) is active:

- **Per-tool token bucket ([`limiter.go#L167-L200`](../../internal/ratelimit/limiter.go#L167-L200)):** Tracks `golang.org/x/time/rate.Limiter` instances keyed by `(clientID, upstream, tool)` (default `20 req/s`, burst `40`), dynamically calling `SetLimitAt`/`SetBurstAt` on hot reloads and evicting the oldest bucket (preferring the current client's oldest entry) when the map reaches `maxBucketEntries = 4096`. Exceeding the bucket denies with `core.ErrCodeRateOrLoop` (`-32014`).
- **Retry idempotency cache ([`limiter.go#L207-L229`](../../internal/ratelimit/limiter.go#L207-L229)):** When `X-Idempotency-Key` (`call.Labels["idempotency_key"]`) is present on `TIER_1_WRITE`+ calls, `OnRequest` looks up `(call.SessionKey(), upstream, tool, key)` against in-memory TTL entries (`idempotency_ttl`, default `60s`) and compares canonical argument hashes (denying mismatches with `-32602`). Matching retries remain subject to the stage-3 loop breaker before populating `idempotency_cached_result`/`idempotency_cache_hit` so `multiplexer.handleToolsCall` replays the stored response without re-invoking the upstream ([`multiplexer.go#L497-L514`](../../internal/multiplexer/multiplexer.go#L497-L514)). Successful non-cache-hit responses (`resp.Error == nil`) populate the cache inside `OnResponse`, reaping expired entries during writes.
- **Canonical loop breaker ([`limiter.go#L231-L259`](../../internal/ratelimit/limiter.go#L231-L259)):** Canonicalizes `call.Arguments` via `core.CanonicalizeJSON`, hashes it with SHA-256 outside `l.mu`, and tracks timestamps per `(call.SessionKey(), upstream, tool, argHash)` across `loop_window` (default `10s`)—recording new timestamps on `CommitRequest`. Once calls reach `loop_threshold` (default `3`), requests deny with `-32014`. Maps at `maxLoopEntries = 8192` prune expired histories and evict the oldest entry (preferring the current client's oldest entry) if unexpired churn still reaches the cap.

## 2. Recursive unwrapping & argument inspection (`internal/inspector`)

### Multi-encoding argument unwrapping

[`UnwrapArguments`](../../internal/inspector/unwrap.go#L56-L67) walks every JSON value up to `maxUnwrapDepth = 16` and `maxUnwrapLeaves = 1024`, automatically unwrapping stringified JSON objects/arrays (`path.<json>`) and expanding up to `maxDecodePasses = 2` decoding passes per leaf ([`expandStringVariants`](../../internal/inspector/unwrap.go#L123-L145), `maxDecodedVariant = 64 KiB`) across:
- Fullwidth ASCII folding (`U+FF01..U+FF5E` → ASCII)
- Percent-encoding (`url.QueryUnescape` / `url.PathUnescape`)
- HTML entity decoding (`html.UnescapeString`)
- Base64 (`Std`, `RawStd`, `URL`, `RawURL`) when length `>= 12` and output is `>= 85%` printable UTF-8 (`\n`, `\r`, `\t`, or `r >= 0x20 && r != 0x7f`)
- Hex (`0x`-optional, even length `>= 16`) when output is `>= 85%` printable UTF-8 ([`decodeOnePass`](../../internal/inspector/unwrap.go#L147-L173))

### Deterministic safety rules

[`ArgInspector.OnRequest`](../../internal/inspector/args.go#L113-L155) checks every decoded variant of every leaf, rejecting violations with `core.ErrCodeArgInspection` (`-32011`):

| Check | Activation | Blocked patterns | Source |
| --- | --- | --- | --- |
| Null bytes | Always | Any `\x00` rune | [args.go#L124-L126](../../internal/inspector/args.go#L124-L126) |
| Path safety | `pathParamKeys` or leading `/`, `./`, `../`, `~/`, `file://`, `/../`, `\..\` | `file://` URIs, `..` traversal segments, sensitive paths (`/.ssh`, `/.aws`, `/etc/shadow`, `master.key`, etc.), symlink escapes outside `rw_binds` + `/tmp` (plus `ro_binds` only on `TIER_0_READ`) | [args.go#L176-L278](../../internal/inspector/args.go#L176-L278) |
| URI / SSRF | `urlParamKeys` or embedded schemes | `file:`, `data:`, `gopher:`, `dict:`, `javascript:`, `vbscript:`, `php:`, `expect:`, cloud metadata (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`), private/link-local/CGNAT/unspecified IPs (including legacy `inet_aton` IPv4), and loopback/`localhost`/`*.localhost` unless `AllowLoopback` is set | [args.go#L280-L417](../../internal/inspector/args.go#L280-L417) |
| Read-only SQL | SQL key/tool name at `TIER_0_READ` | Stacked statements (`;` mid-query after unwrapping `/*!...*/` and stripping nested/unclosed `/* ... */`, `--`, and `#` comments while preserving quoted/dollar-quoted strings) or DDL/DML/exfil keywords (`INSERT`, `DROP`, `COPY`, `LOAD_FILE`, `DBLINK`, `READ_CSV`, `INTO OUTFILE`, etc.) | [args.go#L419-L590](../../internal/inspector/args.go#L419-L590) |
| Shell metachars | Non-exempt keys (skipped for `sqlParamKeys`, `execArgKeys` on `TIER_2_EXEC`+, and free-form `freeformTextKeys` prose/code payloads) | `$(`, `${`, `&&`, `||`, backticks, `<(`, `>(`, `\n`, `\r`, `;`, `\|`, `>`, `<`, and `&` (outside URL contexts) | [args.go#L592-L638](../../internal/inspector/args.go#L592-L638) |

Free-form keys (`content`, `body`, `text`, `patch`, `diff`, `markdown`, etc.) bypass shell metacharacter filtering so normal code/document writes containing `;` or `|` succeed without false positives, while explicit traversal/URI/SQL checks still run on all keys.

## 3. Outbound DLP & Vault redaction (`internal/dlp`)

[`Redactor.OnResponse`](../../internal/dlp/redactor.go#L158-L232) protects both LLM context and operator logs when `security.dlp.enabled` (default `true`):

1. **Response size ceiling ([`redactor.go#L167-L181`](../../internal/dlp/redactor.go#L167-L181)):** Rejects JSON results exceeding `max_response_bytes` (default `512 KiB`) with `ActionDeny` and `core.ErrCodeResponseBlocked` (`-32004`).
2. **Aho-Corasick Vault matching ([`aho.go#L50-L163`](../../internal/dlp/aho.go#L50-L163)):** [`ReloadFromVault`](../../internal/dlp/redactor.go#L94-L107) snapshots all vault secrets (`>= 6` bytes) and builds a single linear-time automaton covering raw plaintext, Base64 (`Std`, `RawStd`, `URL`, `RawURL`), URL-escaped (`url.QueryEscape`), and (for secrets `>= 12` bytes) lower/upper hex encodings. Matches (resolved earliest-start, longest-match) are replaced with `[REDACTED:vault:<key>]`.
3. **Regex & high-entropy scrubbing ([`redactor.go#L35-L45`](../../internal/dlp/redactor.go#L35-L45), [`#L390-L580`](../../internal/dlp/redactor.go#L390-L580)):** Scrubs PEM private keys, AWS (`AKIA...`), GitHub (`ghp_`, `github_pat_`), generic API (`sk-...`), Slack (`xox...`), Google (`AIza...`), JWTs, Outpost tokens (`op_live_...`), URI basic-auth passwords (`uri_secret`), and whitespace-delimited tokens `>= 24` chars with at least two of lower/upper/digit classes exceeding `entropy_threshold` (default `4.5` Shannon bits, ignoring UUIDs and pure hex, and segmenting URLs/absolute paths via `redactStructuredToken`). Malformed or multi-value JSON falls back to `scrubMalformedJSON` rather than failing open unredacted.
4. **Dynamic sensitivity promotion & scrubbing ([`redactor.go#L216-L255`](../../internal/dlp/redactor.go#L216-L255)):** Any redaction raises `call.DynamicSensitivity` to `SECRET` (used downstream by IFC taint tracking) and emits `ActionMutate`. `Redactor.RedactText` reuses the same engine to scrub HITL argument previews and audit reason strings.

## See also

- [Taint tracking and session risk](taint-and-session-risk.md) — consumes `DynamicSensitivity` and blocks downstream exfiltration.
- [Discovery sanitization, risk compiler and TOFU](discovery-and-tofu.md) — sets `CompiledTier` used by idempotency, path, and SQL checks.
- [Secrets vault](secrets-vault.md) — provides `vault.Snapshot()` compiled by Aho-Corasick `BuildMatcher`.
