// Package sanitizer strips hidden Unicode smuggling characters (Tags, Bidi
// controls, zero-width/format/interlinear controls, variation selectors) and
// ANSI/C0/C1 control escape sequences from MCP tool metadata and tool call
// outputs before LLM ingestion.
//
// # Architecture role
//
// [Interceptor] implements `interceptor.Interceptor` and runs first on the
// reverse (response) pass of `interceptor.Pipeline` (`sanitizer ->
// dlpRedactor -> sessionFSM -> taint -> rateLimit`), as wired by
// `internal/daemon`:
//   - [Interceptor.OnResponse] scrubs `resp.Result` and `resp.Error`
//     (`Message` and `Data`) before DLP redaction, session risk tracking, or
//     taint extraction inspect the payload.
//   - [SanitizeText] and [SanitizeJSON] are also called directly by
//     `internal/discovery` (`Guard.InspectDiscoveredTools`) to scrub upstream
//     tool descriptions, input schemas, and annotations before compilation and
//     TOFU pinning, and [SanitizeText] scrubs operator messages in
//     `internal/hitl`.
//
// # Stripped character classes
//
// [SanitizeText] scans input in a single linear pass and removes:
//   - `ansi_escape`: CSI (`ESC [`, bounded at control/UTF-8 bytes), OSC
//     (`ESC ]` ended by BEL, `ESC \`, or 8-bit ST `\xC2\x9C`), DCS/PM/APC/SOS
//     DCS/PM/APC/SOS (`ESC P/^/_/X` terminated by `ESC \` or 8-bit ST), Fe
//     escapes (`ESC 0x40..0x5F`), and bare `ESC` bytes.
//   - `unicode_tag`: Unicode Tags (`U+E0000..U+E007F`).
//   - `variation_selector`: Variation Selectors (`U+FE00..U+FE0F`,
//     `U+E0100..U+E01EF`).
//   - `bidi_control`: Bidirectional overrides/isolates (`U+061C`,
//     `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`).
//   - `zero_width`: Soft hyphens, joiners, invisible math/deprecated format and
//     interlinear annotation controls, BOM (`U+00AD`, `U+034F`, `U+180E`,
//     `U+200B..U+200D`, `U+2060..U+2064`, `U+206A..U+206F`, `U+FEFF`,
//     `U+FFF9..U+FFFB`).
//   - `control_char`: DEL (`0x7F`), C1 controls (`U+0080..U+009F`), and C0
//     controls (`< 0x20` except `\n`, `\r`, `\t`).
//   - `invalid_utf8`: Malformed UTF-8 byte sequences.
//
// # JSON sanitization, key-collision protection, and fail-open behavior
//
// [SanitizeJSON] skips JSON decoding with zero heap allocations on clean
// printable ASCII JSON payloads (containing only safe escapes `\"`, `\\`, `\/`,
// `\n`, `\r`, `\t`). Other payloads decode with `json.Decoder.UseNumber` and
// re-encode with `SetEscapeHTML(false)`. Empty, malformed, or multi-value JSON
// inputs fail open and return the original bytes unchanged.
//
// For JSON objects, clean maps are mutated in place without extra map
// allocations. When any key contains stripped characters, pre-existing clean
// keys are preserved first and cleaned dirty keys are inserted in sorted order
// only if they do not collide with an existing key (preventing a spoofed key
// like `"role\u200b"` from overwriting `"role"`).
//
// # Concurrency and contributor notes
//
// [SanitizeText], [SanitizeJSON], and [Interceptor] are stateless and safe for
// concurrent use (including nil [*Interceptor] receivers). [SanitizeText] takes
// a zero-allocation fast path for clean ASCII and lazily allocates only when a
// dangerous sequence is found, keeping clean non-ASCII UTF-8 allocation-free as
// well.
//
// [Interceptor.OnRequest] is a no-op ([core.ActionAllow]). When
// [Interceptor.OnResponse] strips characters, it records totals and sorted
// categories in `call.Labels["sanitized_count"]` and
// `call.Labels["sanitized_kinds"]` and returns [core.ActionMutate].
package sanitizer
