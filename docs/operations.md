# Operations

This guide covers running Outpost, reading its health and logs, refreshing
registries, and shutting it down cleanly.

## Running

### HTTP mode

```sh
outpost serve --config /etc/outpost/config.yaml
```

Outpost starts its detector worker itself. Build it with `make detector` and
install the model artifacts once with `outpost models pull` (see
[security.md](security.md)). Outpost exits if the worker or the artifacts are
missing or the startup probe fails.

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

Outpost starts its mandatory prompt-injection detector worker before doing
anything else. If the configured model artifacts are missing, the worker
cannot start, or its probe does not report exactly `SAFE` and `INJECTION`,
startup fails with `mandatory prompt-injection detector unavailable`. There is
no unprotected mode.

After the probe succeeds, Outpost starts enabled upstreams and waits up to five
seconds for all of them to become ready. It scans upstream metadata, publishes
the registry and starts accepting agents. If an upstream is unavailable,
Outpost logs a warning and starts anyway; the built-in discovery tools remain
available and the upstream is shown as `degraded` or `stopped` in health.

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
| `ok` | Security is healthy and there is no enabled upstream, or every enabled upstream is ready |
| `starting` | Security is still starting, or at least one enabled upstream is connecting and none is degraded/stopped |
| `degraded` | Security is degraded, or at least one enabled upstream is not ready |

Security degradation takes precedence over upstream readiness. The response
contains:

```json
"security": {
  "status": "ok",
  "prompt_injection": {
    "status": "ok",
    "detector": "onnx",
    "model": "...",
    "revision": "...",
    "labels": ["INJECTION", "SAFE"],
    "checked_at": "..."
  },
  "ocr": {"status": "disabled", "enabled": false}
}
```

`outpost status` prints a one-line security summary in addition to the upstream
table. Detector or OCR diagnostics appear in the health response's `error`
fields; they are sanitized and never include flagged content.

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
- a `security` object with the decision/action, policy, category, labels, score,
  location, finding count and SHA-256 of the flagged chunk (never the content)

Error strings are inspected before being written. A result or upstream error
that fails inspection is replaced with a generic policy error.

There is no built-in rotation for audit or structured logs. Use logrotate or
another external mechanism if files grow.

## Metrics and events

Prometheus text is available at `/metrics` when `metrics.enabled` is true:

```sh
curl -s http://127.0.0.1:8090/metrics
```

Metrics are process-local and reset when Outpost restarts. Labels include the
upstream server, method, status and (for tool calls) tool name. Security
metrics include `outpost_security_detector_up`, `outpost_security_scans_total`,
`outpost_security_blocks_total`, `outpost_security_findings_total`,
`outpost_security_metadata_scans_total` and
`outpost_security_scan_duration_seconds`. The metadata counter increments for
every inspected metadata item, including allowed items, and carries an
`outcome` label (`allow`, `sanitize` or `quarantine`).

The operator event stream is at `/events`:

```sh
curl -N http://127.0.0.1:8090/events
```

It is best-effort SSE. Slow subscribers drop events rather than applying
backpressure to the proxy. Event kinds are `upstream.state`, `tool.call`,
`registry.refresh` and `security.finding`. Security events identify the phase
(`request`, `result` or `metadata`), action, category, location, detector,
label, score and content hash; they never contain flagged text. Metadata item
names are hashed when the item is quarantined.

## Security operations

### Detector lifecycle

The detector is a supervised child process of Outpost; there is nothing to
start separately. Outpost starts it, probes it at startup and every 30 seconds,
and restarts it if it exits. A failed probe marks the detector degraded, sets
`outpost_security_detector_up` to `0`, and makes content scans fail closed. A
successful scan or probe restores health; the gauge updates at the next probe.

If the worker exits unexpectedly, scans fail closed until a probe or scan
succeeds and the supervisor restarts it. There is no manual reset. A worker
binary that cannot be found or started is a startup error.

### Model and worker pinning

Model artifacts are pinned in Outpost's compiled manifest: repository revision,
SHA-256 and exact size of every file. `outpost models pull` verifies each file
before installing it, and Outpost resolves the configured `model` and
`variant` from that manifest at startup. No runtime path downloads or swaps a
model silently.

The worker binary is located through `OUTPOST_DETECTOR_PATH`, next to the
`outpost` executable, or `bin/outpost-detector`. Keep it on local disk with the
rest of the installation. It is statically linked against ONNX Runtime and has
no additional shared libraries to carry. A custom `model_dir` bypasses the
cache and the manifest download, so it is the operator's responsibility to pin
those files.

### OCR

OCR is disabled by default. Enable it only if image content is expected and
Tesseract is installed:

```yaml
security:
  ocr:
    enabled: true
    command: tesseract
    languages: eng
    timeout: 20s
```

If OCR is enabled but the command is missing, startup fails. If OCR fails at
runtime, OCR health becomes `degraded`, affected images are blocked, and a later
successful extraction restores readiness. Images are always blocked while OCR
is disabled. Audio, video and other binary types are always blocked.

### Failure response

- Detector down: requests and results fail closed; metadata is quarantined.
  Check `/health`, `outpost_security_detector_up` and Outpost logs.
- Detector slow: requests may fail closed when the configured timeout is
  exceeded. Keep the detector on local hardware and watch the scan-duration
  histogram.
- OCR down: images are blocked; text traffic continues.
- False positive: the model-card threshold is fixed and cannot be tuned at
  runtime. Review the audit/event hash and the upstream content, then decide
  whether to change the upstream or accept the blocked content.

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
| Startup says detector unavailable | Model artifacts installed for the configured `model`/`variant` (`outpost models pull`); worker binary present (`make detector`, `OUTPOST_DETECTOR_PATH`); `security.prompt_injection` in `/health` for the probe error |
| Everything is blocked after the detector worker exits | Outpost fails closed until a restart/probe succeeds; check `outpost_security_detector_up` and `/health.security.prompt_injection` |
| Images are blocked | OCR is disabled, the command failed, or the image content was flagged; check `security.ocr` health and Outpost logs |
| Tool disappears after an upstream change | Its name/URI/schema may contain flagged structural metadata and was quarantined; inspect security metadata events and logs |
| A benign result was blocked | The fixed classifier threshold flagged it; inspect the security event hash/path and the upstream content, then change the upstream content or accept the block |
