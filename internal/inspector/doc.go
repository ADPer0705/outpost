// Package inspector recursively unwraps obfuscated tool call arguments (URL,
// HTML, Base64, Hex, fullwidth ASCII, nested JSON) and blocks null bytes, path
// traversals, sandbox root escapes, dangerous or SSRF/metadata URIs, read-only
// SQL writes/DDL, and shell metacharacter injection.
package inspector
