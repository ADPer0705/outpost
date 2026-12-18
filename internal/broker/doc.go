// Package broker mints and caches short-lived, RFC 8707 audience-bound
// OAuth 2.1 credentials for remote `streamable_http` MCP upstreams without
// forwarding inbound client bearer tokens.
//
// # Architecture role
//
// [Manager] sits between `internal/daemon`, `internal/secrets`, and
// `internal/transport`:
//   - `internal/daemon`: constructs one [Manager] via [NewManager] with the
//     encrypted [secrets.Vault], attaches [Manager.HeaderProvider] to each
//     OAuth-configured [transport.StreamableHTTPTransport] via
//     `SetHeaderProvider` inside its `TransportFactory`, and calls
//     [Manager.SetVault] on `outpost reload` / `SIGHUP` to rotate credentials
//     and flush cached tokens.
//   - `internal/transport`: invokes the [transport.HeaderProvider] callback on
//     every `StreamableHTTPTransport.Send` call to inject an `Authorization:
//     Bearer <token>` header. Internally, [Manager.GetToken] uses
//     [transport.NewSafeDialer] (SSRF protection) and
//     [transport.BuildTLSConfig] (custom root CA / mTLS) for token-endpoint
//     HTTPS requests.
//   - `internal/secrets` & `internal/config`: [Manager.GetToken] resolves
//     `secret://` references in [config.OAuthConfig.ClientSecret] and
//     [config.OAuthConfig.SubjectToken] via [secrets.Vault.ResolveValue],
//     failing closed if a `secret://` reference is configured without an
//     initialized vault. `internal/preflight` verifies those fields reference
//     vault entries rather than plaintext credentials.
//
// # Supported grants and caching
//
// [Manager.GetToken] supports two OAuth 2.1 grant flows selected by
// [config.OAuthConfig.GrantType]:
//   - `client_credentials` (default when `GrantType` is empty)
//   - `token_exchange` (RFC 8693 token-exchange grant
//     `urn:ietf:params:oauth:grant-type:token-exchange`, sending
//     `subject_token` with
//     `subject_token_type=urn:ietf:params:oauth:token-type:access_token`)
//
// Requests include `resource` (RFC 8707 audience binding) and space-delimited
// `scope` values when configured. Cache keys incorporate `(upstream, tokenURL,
// grantType, clientID, resource, scopes)`. Minted tokens are cached in memory
// for up to 5 minutes (`maxCachedTokenTTL`), bounded by `expires_in` without
// integer overflow, and refreshed when within 10 seconds of expiry
// (`tokenRefreshSkew`); tokens with `expires_in` <= 10 seconds are returned
// without caching, expired entries are swept on cache writes, and capacity is
// bounded at 256 entries with oldest-expiry / lexicographic eviction.
//
// # Security model and reload caveats
//
// Outpost never passes inbound MCP client tokens through to upstreams. Token
// requests enforce:
//   - `https://` on [config.OAuthConfig.TokenURL] with a non-empty host
//     (`http://` is permitted only when [config.UpstreamConfig.AllowLoopback]
//     is true AND the host is loopback: `localhost`, `*.localhost`,
//     `127.0.0.0/8`, or `::1`, normalized via `netip`).
//   - Redirect rejection via `http.Client.CheckRedirect` so 3xx responses
//     cannot downgrade schemes or leak `client_secret` / `subject_token`
//     cross-origin.
//   - Explicit `http.Transport` backed by [transport.NewSafeDialer] (without
//     `HTTP_PROXY`/`HTTPS_PROXY` env inheritance) and
//     [transport.BuildTLSConfig].
//   - Response validation: 256 KiB read cap, 512-byte HTTP error snippet cap,
//     non-empty `access_token` free of `\r`/`\n`/`\x00`, and Bearer-only
//     `token_type` (empty or case-insensitive `"bearer"`).
//
// Reload nuance: [Manager.SetVault] increments an internal vault generation
// counter and clears cached tokens so in-flight pre-reload token fetches cannot
// repopulate the cache with stale credentials, whereas [config.OAuthConfig]
// structural fields (`TokenURL`, `ClientID`, `Resource`, `Scopes`) snapshotted
// by [Manager.HeaderProvider] when the transport was built remain active until
// the upstream is restarted (`outpost upstream restart`).
//
// # Concurrency and contributor notes
//
// [Manager] is nil-safe, zero-value safe, and safe for concurrent use across
// goroutines. Token endpoint HTTP requests run outside `m.mu` so slow IdP
// round-trips do not block other upstreams (concurrent cache misses for the
// same key may issue parallel refreshes). `m.now` (`time.Now` by default) can
// be overridden in tests for deterministic TTL and expiry testing.
package broker
