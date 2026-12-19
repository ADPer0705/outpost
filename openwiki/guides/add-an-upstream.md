---
type: how-to
title: Add an upstream
description: Configure stdio and streamable_http MCP upstreams with trust and sensitivity labels, sandboxing, egress allowlists, and lifecycle settings.
tags: [guide, upstream, stdio, streamable-http, sandbox]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
  - id: openwiki-source-121a867fdb88d411bd1ee9fc
    resource: repo://internal/core/types.go
  - id: openwiki-source-bfc70e51b76e7f69af95c2d2
    resource: repo://internal/supervisor/doc.go
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Add an upstream

An **upstream** is an MCP server Outpost fronts for you. Names must not contain `__` — that separator is reserved for namespacing tools as `<upstream>__<tool>`. You add one of two kinds:

- **stdio** — a local command Outpost launches and supervises (ideally Bubblewrap-sandboxed).
- **streamable_http** — a remote `POST` endpoint reached through the SSRF-pinned dialer, optionally with mTLS and OAuth.

## Add a sandboxed stdio server

```bash
outpost upstream add fs --rw-bind /tmp/workspace -- \
  npx -y @modelcontextprotocol/server-filesystem /tmp/workspace

outpost upstream add docs --allow-domain registry.npmjs.org -- \
  uvx some-docs-mcp-server
```

`--allow-domain` implies sandbox network access routed through the egress proxy (exact host or `*.domain` subdomain, optional `:port`); without it the sandbox runs with `--unshare-net` and no egress. Useful flags: `--ro-bind`/`--rw-bind`, `--memory-max-mb`, `--max-open-files`, `--no-seccomp`, `--no-landlock`, `--no-default-ro-binds`, `--env KEY=VALUE` (repeatable; values may be `secret://name`), `--trust`, `--sensitivity`, `--mode eager|on_demand`, `--idle-timeout`, `--max-restarts`, `--restart-window`.

## Add a remote HTTP server

```bash
outpost upstream add github --url https://mcp.example.com/mcp \
  --trust untrusted --sensitivity public \
  --ca-file ~/.config/outpost/ca.pem \
  --client-cert ~/.config/outpost/client.pem \
  --client-key ~/.config/outpost/client-key.pem
```

Add OAuth brokering with `--oauth-token-url`, `--oauth-client-id`, `--oauth-client-secret secret://github_oauth`, `--oauth-resource`, `--oauth-scope`, and `--oauth-grant-type client_credentials|token_exchange`. `--allow-loopback` relaxes the dialer's loopback block — keep it off outside local development.

## Labels that drive the security model

- `trust` — `trusted | semi_trusted | untrusted`. Sandboxed stdio without network defaults toward `trusted`; `streamable_http`, network-enabled, and unsandboxed upstreams default toward `untrusted`.
- `sensitivity` — `public | internal | confidential | secret`, omitted means `internal`. This is what the upstream may read; it feeds taint tracking and the session risk FSM.

These labels are not decoration: they determine whether a tool compiles as an `ExfilSink`, whether elevated sessions must ask before calling it, and how taint is ingested from its responses.

## Lifecycle

`eager` upstreams start at daemon boot; `on_demand` (the default mode when omitted) start on first use and are reaped after `idle_timeout`. Unexpected exits retry with exponential backoff (500 ms × 2^(attempt−1), capped at 10 s) and trip a circuit breaker into `failed` after `max_restarts` (default 5) within `restart_window` (default 1m) until an operator restarts them.

## Verify before serving

```bash
outpost doctor --strict        # static audit: plaintext secrets, unsandboxed stdio, toxic combos
outpost upstream ls            # review what you registered
outpost upstream show fs       # inspect one upstream's resolved config
outpost status                 # live health via the control socket (daemon running)
```

Manage a running upstream with `outpost upstream start|stop|restart <name>`; edit with `upstream set` (`--unset-env`/`--unset-header` remove keys). Command/args/env/sandbox changes apply on upstream restart, not on hot reload — see [Operations and reloads](operations-and-reloads.md). For the deep mechanics see [Sandbox, network, and runtime limits](../security/sandbox-network-and-runtime-limits.md) and the [Configuration reference](../reference/configuration.md).
