# Operations

This guide covers running Outpost, reading its health and logs, refreshing
registries, and shutting it down cleanly.

## Running

### HTTP mode

```sh
outpost serve --config /etc/outpost/config.yaml
```

The default endpoint is `http://127.0.0.1:8090/mcp`, with `/health`, `/metrics`
and `/events` on the same listener. Logs go to stdout; when
`logging.file` is set, the same records are appended there.

Outpost binds to loopback by default. If it must listen on another interface,
put it behind a reverse proxy that provides TLS and, if needed, access control
for `/health`, `/metrics` and `/events`. Outpost does not terminate TLS.

### Stdio mode

```sh
outpost serve --config /etc/outpost/config.yaml --stdio
```

The agent launches Outpost as its MCP command. stdout carries protocol frames;
logs go to stderr. Do not add wrapper scripts that print to stdout.

### Startup behavior

Outpost starts enabled upstreams and waits up to five seconds for all of them
to become ready. It then publishes the registry and starts accepting agents. If
an upstream is unavailable, Outpost logs a warning and starts anyway; the
built-in discovery tools remain available and the upstream is shown as
`degraded` or `stopped` in health.

A failure during initial feature discovery is handled like a failed connection:
the session is closed, the upstream is marked `degraded`, and the supervisor
retries according to the configured restart policy. Outpost never publishes an
upstream as `ready` before its initial discovery has succeeded.

This startup barrier exists so the first `tools/list` does not silently omit
upstream features. It is bounded, not a guarantee that a broken upstream will
be fixed.

### Shutdown

SIGINT and SIGTERM cancel the run context. Outpost stops the HTTP server
(graceful shutdown with a five-second budget), stops upstream supervisors,
closes upstream sessions and waits for child processes, then closes the audit
and log files. On Unix, configured stdio children are terminated as a process
group so grandchildren do not leak.

## Health and status

```sh
curl http://127.0.0.1:8090/health
outpost status
outpost status --endpoint http://127.0.0.1:8090
```

`/health` always returns HTTP 200. Inspect the `status` field:

| Status | Meaning |
| --- | --- |
| `ok` | No enabled upstream, or every enabled upstream is ready |
| `starting` | At least one enabled upstream is connecting and none is degraded/stopped |
| `degraded` | At least one enabled upstream is not ready |

The response includes total/configured, enabled, disabled and ready counts, and
per-upstream status, transport, discovered feature counts, restart count and
the last connection/refresh error. Disabled upstreams do not affect the
aggregate status.

Feature counts in `/health` are the **discovered** lists. Features that were
skipped during registration (invalid names, collisions, invalid schemas,
malformed templates) are still counted here. `outpost_list_servers` and
`outpost_server_info` report the **exposed** view.

## Logs and audit trail

Structured process logs are controlled by `logging.level`, `logging.format` and
`logging.file`. In HTTP mode they go to stdout; in stdio mode they go to stderr.

The audit trail is separate and append-only JSONL. Read it with:

```sh
outpost logs
outpost logs --lines 100
outpost logs --follow
```

`outpost logs` resolves the same config path as other commands and reads
`logging.audit_file`, or `audit.jsonl` beside the config when unset. A missing
audit file produces a clear "no audit trail yet" error. `--follow` and
`--lines` cannot be combined. Ctrl-C while following exits successfully.

Audit records contain request metadata, not full arguments or result payloads:

- agent and client identity, when available
- upstream server and method/tool
- direction (`client->proxy`, `upstream->proxy`, `proxy->client`)
- duration, outcome and error text
- negotiated protocol version and session ID, when available

There is no built-in rotation for audit or structured logs. Use logrotate or
another external mechanism if files grow.

## Metrics and events

Prometheus text is available at `/metrics` when `metrics.enabled` is true:

```sh
curl -s http://127.0.0.1:8090/metrics
```

Metrics are process-local and reset when Outpost restarts. Labels include the
upstream server, method, status and (for tool calls) tool name.

The operator event stream is at `/events`:

```sh
curl -N http://127.0.0.1:8090/events
```

It is best-effort SSE. Slow subscribers drop events rather than applying
backpressure to the proxy. Event kinds are `upstream.state`, `tool.call` and
`registry.refresh`.

## Refresh and reconnection

Upstream list-change notifications trigger an immediate refresh. A five-minute
periodic refresh is a fallback for servers that do not send them.

Agents and operators can force a refresh with the built-in tool:

```json
{"name": "outpost_refresh", "arguments": {"server": "filesystem"}}
```

Omit `server` to refresh all ready upstreams. The call waits for discovery to
complete and returns `{"refreshed":"filesystem"}` or
`{"refreshed":"all servers"}`. Unknown or not-ready servers return a tool
error. Refreshing all skips degraded/stopped servers.

A failed refresh preserves the last successful lists and records the error in
health/discovery output. Check `error` and retry when the upstream is healthy.

Reconnects use exponential backoff from one to 30 seconds. `restart: never`
stops after the first failure, `always` retries even after a clean child exit,
and `on-failure` (the default) retries only after an unclean exit.

## Agent token management

```sh
outpost agent add desktop
outpost agent list
outpost agent rotate desktop
outpost agent remove desktop
```

The token is printed only when it is created or rotated. Store it in the
agent's credential store. Restart Outpost after changing the agent list or
rotating a token so the verifier reloads the configuration.

If no agents remain configured, the HTTP MCP endpoint becomes unauthenticated.
Check this deliberately before exposing the listener.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Agent gets HTTP 401 | Token was copied correctly; agent is still configured; token has not been rotated; use `Authorization: Bearer <token>` |
| Agent lists only built-ins | Upstream status in `/health`; startup warning in logs; call `outpost_refresh` |
| `outpost status` cannot connect | Outpost is running in HTTP mode and `--endpoint`/`listen.http` point at the right host and port; health is unauthenticated |
| stdio client fails to initialize | Logs must be on stderr; no wrapper prints to stdout; the configured upstream command is executable |
| Upstream repeatedly restarts | Inspect the `error` field and structured logs; verify command, URL, headers and environment; check timeout |
| Resource read returns unknown resource | Resource must be in the discovered list; use `outpost_server_info` for the exact exposed URI; templates need a matching concrete URI |
| Audit file is empty | Requests must reach the proxy; audit path is beside the config unless `logging.audit_file` is set; check file permissions |
