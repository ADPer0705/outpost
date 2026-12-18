// Package inspector recursively unwraps obfuscated tool call arguments and
// blocks unsafe paths, SSRF/metadata URIs, read-only SQL violations, and
// shell metacharacter injection before tool execution.
//
// # Architecture role
//
// [ArgInspector] implements `interceptor.Interceptor` and runs on the forward
// (request) pass of `interceptor.Pipeline` (`rateLimit -> policy ->
// argInspector -> taint -> sessionFSM`), as wired by `internal/daemon`:
//   - [ArgInspector.OnRequest] inspects `tools/call` arguments after
//     authorization/tier policy and before taint tracking and risk FSM checks,
//     failing closed with [core.ActionDeny] and [core.ErrCodeArgInspection]
//     (-32011).
//   - [UnwrapArguments] and [LeafValue] are also called directly by
//     `internal/taint` (`Store.OnRequest`) and `internal/dlp`
//     (`Redactor.OnRequest`) so cross-turn exfiltration and secret guards
//     evaluate the same decoded argument variants.
//   - Tier-aware rules consume `call.CompiledTier` (assigned by
//     `internal/compiler` / `internal/discovery`), and per-upstream sandbox and
//     network rules are read dynamically from `getConfig()`
//     ([config.UpstreamConfig]: `Sandbox`, `AllowLoopback`).
//
// # Recursive unwrapping
//
// [UnwrapArguments] traverses JSON objects and arrays in deterministic sorted
// key order up to `maxUnwrapDepth` (16) and `maxUnwrapLeaves` (1024),
// unwrapping nested JSON strings (`<json>`) from both raw values and decoded
// variants, and runs up to `maxDecodePasses` (2) BFS decoding passes per
// string leaf (capping decoded candidates at `maxDecodedVariant`, 64 KiB):
//   - Fullwidth ASCII folding (`U+FF01..U+FF5E` to ASCII)
//   - URL query and path unescaping (when `%` is present)
//   - HTML entity unescaping (when `&` is present)
//   - Base64 (`StdEncoding`, `RawStdEncoding`, `URLEncoding`,
//     `RawURLEncoding`; >= 12 chars, no whitespace, >= 4 decoded bytes, bounded
//     decoded size <= `maxDecodedVariant`)
//   - Hexadecimal (with optional `0x`/`0X` prefix; >= 16 hex chars, >= 8
//     decoded bytes, bounded decoded size <= `maxDecodedVariant`)
//
// Base64 and hex candidates are accepted only when the decoded bytes are valid
// UTF-8 and at least 85% printable (`\n`, `\r`, `\t`, printable ASCII/UTF-8).
//
// # Inspection checks
//
// Every decoded variant of each [LeafValue] is checked in order:
//  1. Null bytes: Any NUL byte (`\x00`) is blocked unconditionally.
//  2. Path safety (`pathParamKeys` or path-like prefixes/`/../`/`\..\`):
//     Blocks `file://` URIs, explicit `..` traversal segments (checked before
//     `filepath.Clean`), sensitive path fragments (`/.ssh`, `/.gnupg`, `/.aws`,
//     `/.kube`, `/.env`, `/etc/shadow`, `/etc/passwd`, `/etc/sudoers`,
//     `master.key`, `secrets.enc`, `audit.key` across both cleaned relative/
//     absolute paths and symlink-resolved targets), and sandbox bind-root
//     escapes when `Sandbox.Enabled` is true with configured binds (walking
//     ancestors to resolve symlinks against `/tmp`, `Sandbox.RWBinds`, and
//     `Sandbox.ROBinds` on [core.Tier0Read]).
//  3. URL / SSRF safety (`urlParamKeys` or scheme prefixes): Blocks bad
//     schemes (`file:`, `data:`, `gopher:`, `dict:`, `javascript:`,
//     `vbscript:`, `php:`, `expect:`), non-HTTP(S) schemes, missing hosts,
//     cloud metadata targets (`169.254.169.254`, `metadata.google.internal`,
//     `metadata.goog`, ignoring trailing dots), private/CGNAT
//     (`100.64.0.0/10`)/link-local (`169.254.0.0/16`)/multicast/unspecified
//     IPs (stripping IPv6 zone IDs before unmapping IPv4-mapped IPv6 addresses,
//     plus legacy `inet_aton` hex/octal/decimal/shorthand IPv4 literals), and
//     loopback/`localhost`/`*.localhost` unless `AllowLoopback` is enabled.
//  4. Read-only SQL ([core.Tier0Read] with `sqlParamKeys` or SQL-named tools
//     matching `sql`, `query`, `read_query`, or `select_*`): Unwraps MySQL
//     conditional comments (`/*!...*/`), strips nested/unclosed `/* ... */`
//     block comments plus `--` and `#` line comments while keeping quoted and
//     dollar-quoted string literals intact, blocks stacked statements (`;`),
//     and blocks DML/DDL/exfiltration keywords (`INSERT`, `UPDATE`, `DELETE`,
//     `DROP`, `ALTER`, `TRUNCATE`, `CREATE`, `REPLACE`, `MERGE`, `GRANT`,
//     `REVOKE`, `EXEC`/`EXECUTE`/`CALL`/`DO`/`PREPARE`/`DEALLOCATE`, `ATTACH`,
//     `PRAGMA`, `VACUUM`, `COPY`, `LOAD_FILE`, `LOAD_EXTENSION`, `LO_IMPORT`,
//     `LO_EXPORT`, `LO_GET`, `LO_PUT`, `PG_READ_FILE`, `PG_READ_BINARY_FILE`,
//     `PG_LS_DIR`, `DBLINK`, `DBLINK_CONNECT`, `READ_CSV`, `READ_CSV_AUTO`,
//     `READ_TEXT`, `READ_PARQUET`, `INTO OUTFILE/DUMPFILE`).
//  5. Shell metacharacters: Blocks `$(`, `${`, `&&`, `||`, “ ` “, `<(`,
//     `>(`, `\n`, `\r`, `;`, `|`, `>`, `<`, and `&` (outside URLs) unless
//     the key is in `sqlParamKeys`, `freeformTextKeys` (prose/code/markdown),
//     or `execArgKeys` on [core.Tier2Exec] or higher.
//
// # Concurrency and contributor notes
//
// [ArgInspector] is stateless, nil-safe, and safe for concurrent use; it
// reads upstream configuration per call via `getConfig()`.
// [ArgInspector.OnResponse] is a no-op ([core.ActionAllow]), and
// non-`tools/call` or empty-argument requests pass through without unwrapping.
package inspector
