// Package ingress implements Outpost's hardened HTTP Streamable ingress
// ([HTTPHandler]) alongside DNS-rebinding defense ([ValidateHostAndOrigin])
// and strict single-frame JSON-RPC 2.0 parsing ([ParseStrictJSONRPC]).
//
// # Architecture role
//
// `internal/ingress` sits at the edge of the Outpost proxy between MCP HTTP
// clients and [multiplexer.Multiplexer]:
//   - `internal/daemon`: constructs one [HTTPHandler] via [NewHTTPHandler]
//     with a live [interceptor.ConfigProvider] and the initialized
//     [multiplexer.Multiplexer], then calls [HTTPHandler.Register] on the
//     listening `*http.ServeMux`.
//   - `internal/core`: attaches per-request [core.RequestMeta] (`SessionID`,
//     `TraceID`, `SpanID`, `TraceParent`, `IdempotencyKey`) onto the request
//     context before invoking [multiplexer.Multiplexer.HandleMessage].
//
// # Hardening & HTTP endpoints
//
// [HTTPHandler.Register] mounts three endpoints:
//   - `GET /healthz`: unauthenticated liveness check returning `{"ok":true}`.
//   - `GET /mcp`: validates `Host`/`Origin` ([ValidateHostAndOrigin]) and
//     rejects with `405 Method Not Allowed` (`Allow: POST`) since Outpost serves
//     Streamable HTTP synchronously over `POST`.
//   - `POST /mcp`: enforces checks in strict order:
//     1. Host & Origin DNS-rebinding check (`403 Forbidden`).
//     2. Constant-time SHA-256 `Authorization: Bearer <token>` authentication
//        against configured client hashes (`401 Unauthorized` with
//        `WWW-Authenticate: Bearer realm="outpost"`), stripping the
//        `Authorization` header before forwarding.
//     3. Hard `MaxBodyBytes` request limit (default 4 MiB, returning
//        `413 Request Entity Too Large` rather than silent truncation).
//     4. Single-frame scalar-ID JSON-RPC 2.0 validation via
//        [ParseStrictJSONRPC] (`400 Bad Request`), rejecting batch arrays.
//     5. Optional `Mcp-Method` header consistency verification (`400`).
//     6. Client-bound `Mcp-Session-Id` minting (`initialize`, 30-minute idle TTL)
//        and cross-client binding verification (`404 Not Found` on mismatch,
//        `400` when `require_session_id` is true and missing).
//     7. W3C `Traceparent` propagation and `X-Idempotency-Key` forwarding;
//        JSON-RPC notifications returning nil yield `202 Accepted`.
//
// # Concurrency and contributor notes
//
// [HTTPHandler] is safe for concurrent use by `net/http` request goroutines.
package ingress
