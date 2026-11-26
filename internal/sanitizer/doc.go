// Package sanitizer strips hidden Unicode smuggling characters (Tags, Bidi
// controls, zero-width chars, variation selectors) and ANSI/C0 escape sequences
// from MCP tool metadata and tool call outputs before LLM ingestion.
package sanitizer
