// Package audit provides an asynchronous, tamper-evident JSONL audit logger
// and best-effort OTLP/HTTP trace exporter for MCP tool calls.
//
// Logger serializes Event records on a bounded channel, optionally hash-chains
// and Ed25519-signs each entry via Signer, maintains a preloaded in-memory
// ring buffer for live tailing via Subscribe, and exports W3C trace spans when
// an OTLP endpoint is configured. VerifyChain validates log integrity offline.
package audit
