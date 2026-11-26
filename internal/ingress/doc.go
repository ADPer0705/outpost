// Package ingress implements the hardened HTTP ingress handler for MCP
// Streamable HTTP and health checks.
//
// HTTPHandler serves GET /healthz, rejects GET /mcp with 405 Method Not Allowed,
// and guards POST /mcp with Host/Origin DNS rebinding checks, constant-time
// bearer token verification, hard request size limits, strict scalar JSON-RPC
// parsing, client-bound Mcp-Session-Id validation, and W3C Traceparent headers.
package ingress
