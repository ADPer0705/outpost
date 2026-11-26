// Package transport defines UpstreamTransport and provides hardened stdio and
// Streamable HTTP transport implementations for upstream MCP servers.
//
// Build constructs StdioTransport (running child processes optionally inside
// Linux Bubblewrap with pluggable SandboxHook) or StreamableHTTPTransport
// (enforcing SafeDialer DNS-pinning anti-SSRF, optional mTLS, SSE parsing, and
// dynamic HeaderProvider token injection).
package transport
