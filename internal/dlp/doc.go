// Package dlp provides Data Loss Prevention (DLP) for Outpost by blocking
// high-confidence secrets in untrusted outbound tool requests, enforcing
// response size ceilings, and redacting vault secrets, frozen credential
// formats, Base64 text blobs, and high-entropy tokens from responses and
// error reasons.
//
// # Architecture role
//
// [Redactor] implements `interceptor.Interceptor` inside `interceptor.Pipeline`
// (`internal/daemon`):
//   - Request pass (`OnRequest`): inspects unwrapped `tools/call` arguments via
//     `inspector.UnwrapArguments` when targeting untrusted upstreams or
//     exfiltration sinks (`ExfilSink`), blocking vault secrets, Outpost
//     `op_live_` tokens, and PEM private keys with [core.ActionDeny]
//     ([core.ErrCodeTaintExfil]).
//   - Response pass (`OnResponse`): runs after `sanitizer` and before
//     `sessionFSM`/`taint`, inspecting and mutating `resp.Result` and
//     `resp.Error` (`Message` and `Data`) before payloads reach session
//     tracking, taint analysis, or the MCP client.
//   - Reason scrubber ([Redactor.RedactText]): injected into `internal/hitl`,
//     `internal/daemon`, and `internal/multiplexer` (`SetReasonScrubber`) so
//     error and denial reasons never leak credentials.
//   - Live config & vault reloads: configuration is read dynamically per call
//     via `getConfig()` ([config.DLPConfig]: `Enabled`, `MaxResponseBytes`,
//     `EntropyThreshold`), and vault snapshots reload via
//     [Redactor.ReloadFromVault].
//
// # Response detection and redaction pipeline
//
// When enabled, [Redactor.OnResponse] applies five checks in order:
//  1. Size ceiling: If `len(resp.Result)` (plus `len(resp.Error.Message)` and
//     `len(resp.Error.Data)` when `resp.Error != nil`) exceeds
//     `MaxResponseBytes` (default 512 KiB / 524,288 bytes), the payload is
//     blocked with [core.ActionDeny] and [core.ErrCodeResponseBlocked]
//     (-32004).
//  2. Vault Aho-Corasick ([Matcher]): Linear-time multi-pattern matching using
//     sorted compact byte transitions over every vault secret (>= 6 bytes) and
//     its `base64.StdEncoding`, `base64.RawStdEncoding`, `base64.URLEncoding`,
//     `base64.RawURLEncoding`, `url.QueryEscape`, and (for secrets >= 12 bytes)
//     lower/upper hex forms. Matches become `[REDACTED:vault:<key>]`, with
//     overlaps resolved by earliest start, longest span, then key order.
//  3. Frozen credential regexes: Matches fixed structural formats (`pem_key`,
//     `aws_key`, `github_token`, `api_key`, `slack_token`, `google_key`,
//     `jwt`, `outpost_token`, and `uri_secret` preserving scheme/user/@ and
//     already-redacted `[REDACTED:...]` placeholders) as `[REDACTED:<kind>]`.
//  4. Bounded Base64 leaf scrubbing: Printable UTF-8 Base64 blobs (32..65536
//     bytes) are decoded once (`tryRedactBase64Token`), scanned recursively for
//     secrets at any byte alignment, and re-encoded when redacted so inner
//     secrets cannot hide behind non-aligned offsets while benign printable
//     Base64 blobs are not misclassified as high-entropy secrets.
//  5. High-entropy tokens: Whitespace-delimited tokens (>= 24 chars after
//     trimming quotes and `",;()[]{}"`) spanning at least two of lowercase,
//     uppercase, and digit classes and exceeding `EntropyThreshold` (default
//     4.5 bits/char) Shannon entropy become `[REDACTED:high_entropy]`.
//     Existing `[REDACTED:...]` tags, UUIDs, and pure hex strings are skipped;
//     URLs (`://`) and absolute paths (`/`) are split on `/`, `?`, `&`, `=`,
//     and `#` by `redactStructuredToken`.
//
// # Downstream signals and concurrency
//
// When [Redactor.OnResponse] modifies `resp.Result` or `resp.Error`, it sets
// `call.DynamicSensitivity` to [core.SensitivitySecret], records sorted hit
// tags in `call.Labels["dlp_redacted"]`, and returns [core.ActionMutate].
// Disabled DLP config passes through on `OnRequest`, `OnResponse`, and
// `RedactText`.
//
// [Redactor] guards its immutable *[Matcher] pointer with a `sync.RWMutex`.
// [Redactor.ReloadFromVault] builds the new [Matcher] before swapping the
// pointer, so hot-path readers only hold `RLock` long enough to copy it.
package dlp
