---
type: component
title: Upstream Transports and OAuth Broker
description: UpstreamTransport contract, stdio+bwrap spawning via cmd.Env and SandboxHook, Streamable HTTP + SSE framing, SafeDialer anti-SSRF IP pinning, mTLS, and OAuth 2.1 token brokering.
tags: [transport, stdio, bwrap, http, sse, ssrf, mtls, oauth]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-38bd236588c2f1109d628493
    resource: repo://internal/broker/oauth.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-9693720961e4c362f4126aa3
    resource: repo://internal/transport/dialer.go
  - id: openwiki-source-d188bfa473f4942a6435c205
    resource: repo://internal/transport/factory.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
  - id: openwiki-source-df69800cf56b071a474dd33b
    resource: repo://internal/transport/transport.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Upstream Transports and OAuth Broker

`internal/transport` manages low-level upstream wire connections behind the six-method [`UpstreamTransport`](../../internal/transport/transport.go#L14-L28) interface (`Start`, `Send`, `Receive`, `Done`, `PID`, `Close`), constructed explicitly via [`transport.Build`](../../internal/transport/factory.go#L16-L25) for `"stdio"` or `"streamable_http"`. In v2.1.0, transports also integrate `SandboxHook` kernel confinement, DNS-pinned anti-SSRF outbound dialing, mTLS, and `internal/broker` OAuth 2.1 credential exchange.

## Stdio & Bubblewrap transport (`stdio.go`)

[`StdioTransport.Start`](../../internal/transport/stdio.go#L125-L250):
- Requires non-empty `command` and validates environment variable names via [`validateEnvMap`](../../internal/transport/stdio.go#L107-L114) (rejecting empty keys, leading `-`, `=`, `\x00`, `\r`, and `\n`).
- When `sandbox.enabled` is true, requires `bwrap` in `PATH` (`"sandbox enabled but bwrap not found"`), invokes optional [`SandboxHook.PrepareCommand`](../../internal/transport/stdio.go#L33-L35) to retrieve seccomp-bpf FDs (`cmd.ExtraFiles`), egress socket mounts, and shim command wrappers, and builds Bubblewrap arguments via [`buildBwrapArgs`](../../internal/transport/stdio.go#L293-L345).
- **Isolated `cmd.Env` (no `--setenv` leaks):** Passes sanitized baseline variables (`PATH`, `HOME=/tmp`, `LANG=C.UTF-8`), resolved Vault secrets, and sandbox overrides strictly through `cmd.Env` ([`buildSandboxEnv`](../../internal/transport/stdio.go#L267-L291)) instead of `--setenv` CLI arguments, ensuring secrets never appear in `/proc/<pid>/cmdline`.
- **Sandbox flags & namespace flags:** Mounts `/proc`, `/dev`, `/tmp` (`tmpfs`), `/home` (`tmpfs`), skips nonexistent `ro_binds` while binding `rw_binds` unconditionally, applies `--new-session`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`, `--cap-drop ALL`, and adds `--unshare-net` whenever `!sandbox.network || len(sandbox.allowed_domains) > 0`.
- **Framing & crash reporting:** Reads newline-delimited JSON from stdout (`64 KiB` initial / `10 MiB` `maxJSONRPCFrameSize`), logs non-JSON stdout and stderr lines into a 10-line ring exposed via `LastStderr`, and emits the process exit error on `Done()` (`Close` triggers hook cleanup via `sync.Once`).

## Streamable HTTP & SSE transport (`http.go`)

[`StreamableHTTPTransport`](../../internal/transport/http.go#L41-L411) maintains an HTTP/2-capable client (`60s` timeout, `90s` idle pool) backed by `SafeDialer`, HTTPS-downgrade redirect blocking, and optional mTLS:

- **Per-request execution (`Send`, [`http.go#L181-L320`](../../internal/transport/http.go#L181-L320)):** Posts JSON with `Accept: application/json, text/event-stream`, applies static headers plus optional dynamic [`HeaderProvider`](../../internal/transport/http.go#L33) (OAuth broker), attaches any saved `Mcp-Session-Id`, updates session IDs from response headers, clears `sessionID` and returns `ErrSessionExpired` on HTTP `404` when a session was active, treats `202` and empty `200` bodies as bodyless success, reads error bodies up to `4096` bytes on non-2xx status, and dispatches either JSON or SSE (`text/event-stream` via `consumeSSE`).
- HTTP transports report `PID() == 0` and close `Done()` only when `Close()` is called.

## DNS-pinning SafeDialer & mTLS (`dialer.go`)

Every outbound HTTP upstream and sandbox egress proxy dials through [`SafeDialer`](../../internal/transport/dialer.go#L49-L194):
- [`ValidateHost`](../../internal/transport/dialer.go#L82-L130) rejects empty hosts, `metadata.google.internal`, `metadata.goog`, and `localhost`/`*.localhost` (unless `AllowLoopback`), resolves DNS once via `LookupNetIP`, verifies **every** returned IP address via `CheckIP`, and rejects the entire lookup if any address fails.
- [`CheckIP`](../../internal/transport/dialer.go#L137-L166) unmaps IPv4-mapped IPv6 addresses and blocks unspecified, multicast, link-local, `169.254.0.0/16` metadata, RFC 1918/ULA private (`IsPrivate()`), `100.64.0.0/10` CGNAT, special-use CIDRs (`0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `64:ff9b::/96`, `2001::/32`, `2002::/16`), and loopback addresses (unless `AllowLoopback`).
- [`DialContext`](../../internal/transport/dialer.go#L174-L194) dials the validated IP literal directly so DNS cannot rebind between check and TCP connect while keeping TLS SNI anchored to the original hostname.
- [`BuildTLSConfig`](../../internal/transport/dialer.go#L201-L234) enforces TLS `>= 1.2`, loads custom `ca_file` roots, and attaches mTLS `client_cert`/`client_key` pairs.

## OAuth 2.1 Token Brokering (`internal/broker`)

[`broker.Manager`](../../internal/broker/oauth.go#L44-L335) guarantees inbound client `Authorization` tokens (already deleted at ingress) are never forwarded upstream. Instead, [`HeaderProvider`](../../internal/broker/oauth.go#L90-L105) injects fresh upstream bearer tokens obtained via [`GetToken`](../../internal/broker/oauth.go#L119-L260):
- Enforces `https://` `token_url` (permitting `http://` only for loopback hosts when `allow_loopback: true`).
- Resolves `secret://` in `client_secret` and `subject_token` dynamically from `Vault`, supporting both `client_credentials` and RFC 8693 `token_exchange` (`urn:ietf:params:oauth:grant-type:token-exchange`), along with optional RFC 8707 `resource` audience indicators and scopes.
- Sends token requests through `SafeDialer` and `BuildTLSConfig` (`10s` timeout, redirects blocked, `CloseIdleConnections` on completion) and caches tokens keyed by `(upstream, resource, scopes)` capped at `maxCachedTokenTTL = 5m` with a `10s` refresh safety margin.

## See also

- [Kernel sandbox and egress proxy](sandbox-and-egress.md) — `SandboxHook` implementation and netns egress enforcement.
- [Secrets vault](secrets-vault.md) — `cmd.Env` credential isolation and `secret://` resolution.
- [Supervisor](supervisor.md) — lifecycle management, retries, and circuit breaker handling.
