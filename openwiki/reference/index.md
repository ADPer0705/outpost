# Reference

Exact contracts for flags, configuration keys, HTTP endpoints, error codes, packages, and terminology.

## Interfaces and APIs

- **[CLI reference](cli.md)** — Complete `outpost` command tree, global flags, JSON output contract, and mutation/reload guarantees.
- **[Configuration reference](configuration.md)** — Every `outpost.yaml` key with defaults, validation bounds, and reload behavior.
- **[HTTP API (MCP ingress)](http-api.md)** — The `POST /mcp` wire contract: check order, bearer auth, strict JSON-RPC, sessions, headers, and supported methods.
- **[Control plane API](control-plane-api.md)** — HTTP-over-Unix-socket `/v1/*` API on `admin.sock`: routes, payloads, limits, and socket security.
- **[Web UI API](web-ui-api.md)** — Loopback `/api/*` API used by the embedded Web UI: bootstrap auth, CSRF, NDJSON streaming, and route groups.

## Lookups

- **[Errors and limits](errors-and-limits.md)** — JSON-RPC `-32xxx` error codes, HTTP status matrix across all surfaces, decision actions, and key numeric bounds.
- **[Package map](package-map.md)** — Responsibility and key entrypoints for `cmd/outpost` and every `internal/*` package, grouped by layer.
- **[Glossary](glossary.md)** — Concise definitions of Outpost and MCP security terms used throughout this wiki.

Related: [Architecture](../architecture/) · [Guides](../guides/) · [Wiki home](../index.md)
