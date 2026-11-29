// Package inspector recursively unwraps obfuscated tool call arguments and
// blocks unsafe paths, SSRF/metadata URIs, read-only SQL violations, and
// shell metacharacter injection before tool execution.
//
// # Architecture role
//
// [ArgInspector] implements [core.Interceptor] and runs on the forward
// (request) pass of [interceptor.Pipeline] (`rateLimit -> policy ->
// argInspector -> taint -> sessionFSM`), as wired by `internal/daemon`:
//   - [ArgInspector.OnRequest] inspects `tools/call` arguments after
//     authorization/tier policy and before taint tracking and risk FSM checks,
//     failing closed with [core.ActionDeny] and [core.ErrCodeArgInspection]
//     (-32011).
//   - [UnwrapArguments] and [LeafValue] are also called directly by
//     `internal/taint` (`Store.OnRequest`) so cross-turn exfiltration checks
//     evaluate the same decoded argument variants.
//   - Tier-aware rules consume `call.CompiledTier` (assigned by
//     `internal/compiler` / `internal/discovery`), and per-upstream sandbox and
//     network rules are read dynamically from `getConfig()`
//     ([config.UpstreamConfig]: `Sandbox`, `AllowLoopback`).
//
// # Recursive unwrapping
//
// [UnwrapArguments] traverses JSON objects and arrays up to `maxUnwrapDepth`
// (16), unwrapping nested JSON strings (`<json>`), and runs up to
// `maxDecodePasses` (2) BFS decoding passes per string leaf (capping decoded
// candidates at `maxDecodedVariant`, 64 KiB):
//   - Fullwidth ASCII folding (`U+FF01..U+FF5E` to ASCII)
//   - URL query/path unescaping (when `%` is present)
//   - HTML entity unescaping (when `&` is present)
//   - Base64 (`StdEncoding`, `RawStdEncoding`, `URLEncoding`,
//     `RawURLEncoding`; >= 12 chars, no whitespace, >= 4 decoded bytes)
//   - Hexadecimal (with optional `0x` prefix; >= 16 hex chars, >= 8 decoded
//     bytes)
//
// Base64 and hex candidates are accepted only when the decoded bytes are valid
// UTF-8 and at least 85% printable (`\n`, `\r`, `\t`, or `0x20..0x7e`).
//
// # Inspection checks
//
// Every decoded variant of each [LeafValue] is checked in order:
//  1. Null bytes: Any NUL byte (`\x00`) is blocked unconditionally.
//  2. Path safety (`pathParamKeys` or path-like prefixes/`/../`/`\..\`):
//     Blocks `file://` URIs, explicit `..` traversal segments (checked before
//     `filepath.Clean`), sensitive path fragments (`/.ssh`, `/.gnupg`, `/.aws`,
//     `/.kube`, `/.env`, `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`,
//     `master.key`, `secrets.enc`, `audit.key`), and sandbox bind-root escapes
//     when `Sandbox.Enabled` is true with configured binds (resolving symlinks
//     against `/tmp`, `Sandbox.RWBinds`, and `Sandbox.ROBinds` on
//     [core.Tier0Read]).
//  3. URL / SSRF safety (`urlParamKeys` or scheme prefixes): Blocks dangerous
//     schemes (`file:`, `data:`, `gopher:`, `dict:`, `javascript:`, `vbscript:`,
//     `php:`, `expect:`), non-HTTP(S) schemes, missing hosts, cloud metadata
//     targets (`169.254.169.254`, `metadata.google.internal`),
//     private/link-local/unspecified IPs, and loopback/`localhost` unless
//     `AllowLoopback` is enabled on the upstream.
//  4. Read-only SQL ([core.Tier0Read] with `sqlParamKeys` or SQL-named tools):
//     Strips `/* ... */` and `--` comments, blocks stacked statements (`;`), and
//     blocks DML/DDL/exfiltration keywords (`INSERT`, `UPDATE`, `DELETE`,
//     `DROP`, `ALTER`, `TRUNCATE`, `CREATE`, `REPLACE`, `GRANT`, `REVOKE`,
//     `EXEC`/`EXECUTE`/`CALL`, `ATTACH`, `PRAGMA`, `VACUUM`, `COPY`,
//     `LOAD_FILE`, `PG_READ_FILE`, `PG_LS_DIR`, `INTO OUTFILE/DUMPFILE`).
//  5. Shell metacharacters: Blocks `$(`, `&&`, `||`, `` ` ``, `;`, and `|`
//     unless the key is in `freeformTextKeys` (prose/code/markdown fields) or
//     in `execArgKeys` on [core.Tier2Exec] or higher.
//
// # Concurrency and contributor notes
//
// [ArgInspector] is stateless and safe for concurrent use; it reads upstream
// configuration per call via `getConfig()`. [ArgInspector.OnResponse] is a
// no-op ([core.ActionAllow]), and non-`tools/call` or empty-argument requests
// pass through without unwrapping.
package inspector
