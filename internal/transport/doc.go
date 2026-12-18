// Package transport defines [UpstreamTransport] and provides hardened stdio
// ([StdioTransport]) and Streamable HTTP ([StreamableHTTPTransport])
// implementations for communicating with upstream MCP servers, along with
// anti-SSRF dialing ([SafeDialer]) and TLS/mTLS configuration
// ([BuildTLSConfig]).
//
// # Architecture role
//
// transport sits at the boundary between Outpost's control plane and external
// MCP server processes or HTTP endpoints:
//   - `internal/daemon` builds a [TransportFactory] via [Build], attaches
//     `internal/sandbox.Manager` as a [SandboxHook] on [StdioTransport], and
//     attaches `internal/broker.Manager.HeaderProvider` as a [HeaderProvider]
//     on [StreamableHTTPTransport].
//   - `internal/supervisor` owns transport lifecycle (`Start`, `Done`, `PID`,
//     `Close`) and restart-with-backoff supervision.
//   - `internal/multiplexer` calls `Send`, consumes `Receive`, and handles
//     [ErrSessionExpired] by re-handshaking MCP sessions.
//   - [SafeDialer] and [BuildTLSConfig] are also reused by `internal/sandbox`
//     (egress proxy) and `internal/broker` (OAuth token requests).
//
// # Security hardening
//
//   - [StdioTransport]: Validates environment variable names (`validateEnvMap`)
//     on both resolved vault secrets and sandbox hook overrides, passes secrets
//     via `cmd.Env` rather than `--setenv` CLI arguments (preventing leaks via
//     `/proc/<pid>/cmdline`), configures Bubblewrap namespace/capability
//     isolation (`--unshare-pid/ipc/uts`, `--cap-drop ALL`,
//     `--die-with-parent`, and `--unshare-net` when network is disabled or
//     `AllowedDomains` is set), and compacts multi-line JSON to NDJSON.
//   - [StreamableHTTPTransport] & [SafeDialer]: Performs single-lookup DNS
//     pinning per connection to defeat TOCTOU DNS rebinding and SSRF (blocking
//     loopback/`localhost`/`*.localhost` unless `AllowLoopback`, RFC1918, ULA,
//     CGNAT `100.64.0.0/10`, link-local/metadata `169.254.0.0/16`,
//     `metadata.google.internal`, `metadata.goog`, multicast, and unspecified
//     addresses, stripping IPv6 zone IDs before unmapping), enforces TLS 1.2+
//     with optional custom CA/mTLS, strips `Authorization`, `Cookie`,
//     `Proxy-Authorization`, `Mcp-Session-Id`, and configured headers on
//     cross-origin redirects, and enforces a 10 MiB (`maxJSONRPCFrameSize`)
//     frame limit.
//
// # Concurrency and lifecycle notes
//
// Both transport implementations support safe concurrent `Send` and `Close`:
//   - [StreamableHTTPTransport] tracks active `Send` calls with a wait group
//     and cancels in-flight HTTP requests on `Close` before closing `Receive()`
//     and `Done()`.
//   - [StdioTransport] drains `stdout` and `stderr` pipes via a wait group
//     before calling `cmd.Wait()` (per `os/exec` pipe contracts) so final
//     frames and stderr diagnostics are never lost on fast process exits.
package transport
