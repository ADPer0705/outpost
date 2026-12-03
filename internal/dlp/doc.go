// Package dlp provides outbound Data Loss Prevention (DLP) for Outpost by
// enforcing response size ceilings and redacting vault secrets, known
// credential formats, and high-entropy tokens.
//
// # Architecture role
//
// [Redactor] implements `interceptor.Interceptor` and runs on the reverse
// (response) pass of `interceptor.Pipeline` (`sanitizer -> dlpRedactor ->
// sessionFSM -> taint -> rateLimit`), as wired by `internal/daemon`:
//   - OnResponse inspects and mutates `resp.Result` and `resp.Error`
//     (`Message` and `Data`) before responses reach session tracking, taint
//     analysis, or the MCP client.
//   - [Redactor.RedactText] is injected as a plain-text scrubber into
//     `internal/hitl` and `internal/multiplexer` (`SetReasonScrubber`) so error
//     and denial reasons never leak credentials.
//   - Configuration is read dynamically per response via `getConfig()`
//     ([config.DLPConfig]: `Enabled`, `MaxResponseBytes`, `EntropyThreshold`).
//   - Secret values are snapshotted from [secrets.Vault] at startup and on
//     daemon reload via [Redactor.ReloadFromVault].
//
// # Detection and redaction pipeline
//
// When enabled, [Redactor.OnResponse] applies four layers in order:
//  1. Size ceiling: If `len(resp.Result)` (plus `len(resp.Error.Message)` and
//     `len(resp.Error.Data)` when `resp.Error != nil`) exceeds
//     `MaxResponseBytes` (default 512 KiB / 524,288 bytes), the response is
//     blocked with [core.ActionDeny] and [core.ErrCodeResponseBlocked] (-32004).
//  2. Vault Aho-Corasick ([Matcher]): Linear-time multi-pattern matching across
//     every vault secret (>= 6 bytes) and its `base64.StdEncoding`,
//     `base64.RawStdEncoding`, `base64.URLEncoding`, `base64.RawURLEncoding`,
//     `url.QueryEscape`, and (for secrets >= 12 bytes) lowercase/uppercase hex
//     forms. Matches become `[REDACTED:vault:<key>]`, with overlaps resolved
//     by earliest start, longest span, then lexicographical key order.
//  3. Credential regexes: Matches PEM private keys (`pem_key`), AWS access keys
//     (`aws_key`), GitHub tokens (`github_token`), `sk-` API keys (`api_key`),
//     Slack tokens (`slack_token`), Google API keys (`google_key`), JWTs
//     (`jwt`), Outpost tokens (`outpost_token`), and URI passwords (`uri_secret`,
//     preserving scheme, user, `@`, and any already-redacted `[REDACTED:...]`
//     password placeholder). Matches become `[REDACTED:<kind>]`.
//  4. High-entropy tokens: Whitespace-delimited tokens (>= 24 chars after
//     trimming quotes and `",;()[]{}"`) that contain at least two of lowercase,
//     uppercase, and digit character classes and exceed `EntropyThreshold`
//     (default 4.5 bits/char) Shannon entropy become `[REDACTED:high_entropy]`,
//     preserving all surrounding whitespace verbatim. Existing `[REDACTED:...]`
//     tags, UUIDs, and pure hex strings are skipped to reduce false positives;
//     URLs (`://`) and absolute paths (`/`) are segmented on `/`, `?`, `&`, `=`,
//     and `#` by `redactStructuredToken` (skipping URL scheme and authority) so
//     high-entropy path, query, and fragment segments are still redacted.
//
// # Downstream signals and fail-open behavior
//
// When [Redactor.OnResponse] modifies `resp.Result` or `resp.Error`, it sets
// `call.DynamicSensitivity` to [core.SensitivitySecret], records sorted hit
// tags (`vault:<key>`, `regex:<kind>`, `high_entropy`) in
// `call.Labels["dlp_redacted"]`, and returns [core.ActionMutate].
//
// Empty payloads or disabled DLP config pass through with [core.ActionAllow];
// malformed or multi-value JSON payloads fall back to plain-text redaction via
// `scrubMalformedJSON` and are re-encoded as a JSON string when redacted. JSON
// numbers are preserved via `json.Decoder.UseNumber` and HTML escaping is
// disabled on re-encode.
//
// # Concurrency and contributor notes
//
// [Redactor] guards its `*Matcher` pointer with a `sync.RWMutex`.
// [Redactor.ReloadFromVault] builds a new immutable [Matcher] before swapping
// the pointer, so hot-path readers only hold `RLock` long enough to copy it.
//
// Note that [Redactor.OnRequest] is a no-op ([core.ActionAllow]),
// [Redactor.RedactText] uses `EntropyThreshold` from `getConfig()` when
// available (falling back to 4.5) and is safe on a nil receiver, and vault
// secrets shorter than 6 bytes are ignored by [BuildMatcher] to avoid spurious
// matches.
package dlp
