# Outpost

**Current version: `0.0.1`**

Outpost is an MCP proxy for home labs. It presents many upstream MCP servers
as one MCP server, so an agent can discover and use tools, prompts, resources,
resource templates and completions from a single endpoint.

It is a transparent bridge with a mandatory security layer. Every proxied
request and result passes through one interceptor seam, and every text-bearing
MCP value is inspected by a local prompt-injection classifier before it reaches
an agent or an upstream. Auditing, sandboxing, taint tracking and per-agent
policy can be added through the same security architecture without rewiring the
transports or routing layer.

## What it does

- Connects to upstream servers over **stdio** or **Streamable HTTP**.
- Serves agents over **stdio** or **stateless Streamable HTTP**.
- Namespaces tools and prompts as `server__name` (configurable separator).
- Exposes resources and resource templates under `outpost://server/...`, and
  rewrites resource URIs returned inside tools, prompts and reads.
- Forwards tool arguments, `_meta`, `inputResponses`, `requestState`, results,
  resource URIs and completion requests.
- Supervises upstream connections and reconnects on failure.
- Propagates upstream list changes to agents that subscribe to them.
- Inspects requests, results, errors, schemas and metadata for prompt injection
  with a local classifier; blocks or quarantines findings and fails closed if
  the detector is unavailable.
- Optionally projects images through local Tesseract OCR; unsupported binary
  content is blocked rather than passed unscanned.
- Records structured logs, a JSONL audit trail, Prometheus metrics and an SSE
  event stream, including security verdicts.

There is no legacy HTTP+SSE transport, no WebSocket transport, and no MCP
protocol-version pinning. The Go MCP SDK negotiates a revision independently
with each peer and currently supports `2024-11-05` through `2026-07-28`;
upgrading the SDK widens support.

## Architecture

```
        agents                                  upstream MCP servers
   ┌──────────────┐                          ┌──────────┐ ┌──────────┐ ┌──────────┐
   │ Claude       │                          │ github   │ │ filesys  │ │ home     │
   │ Cursor       │                          └────▲─────┘ └────▲─────┘ └────▲─────┘
   │ custom agent │                               │            │            │
   └──────┬───────┘                               │   stdio (spawned) / HTTP
          │ Streamable HTTP (or stdio)            │
          ▼                                       │
   ┌─────────────────────────────────────────────────────────────────┐
   │                            O U T P O S T                        │
   │  gateway  │  router  │  upstream manager  │  interceptors       │
   │  (mcp.Server)  (names)   (mcp.Client × N)   (security, audit)    │
   │            security inspector (local ONNX worker)                │
   └─────────────────────────────────────────────────────────────────┘
                                 │
                     slog · JSONL audit · Prometheus · event bus
```

- **Gateway** is the agent-facing `mcp.Server`. It exposes built-in discovery
  tools and reconciles the agent-visible registry with upstream snapshots.
- **Router** maps an exposed name or URI back to `(upstream server, original)`.
  Tools and prompts use `server` + `namespace_separator` + `name`; resources
  use `outpost://server/<original-uri>` with the original URI embedded verbatim.
- **Upstream manager** runs one supervisor per configured server: connect,
  discover capabilities and lists, notify the gateway, watch for list changes,
  and reconnect with backoff according to the restart policy.
- **Interceptors** wrap forwarded and built-in calls. The mandatory
  prompt-injection interceptor runs before the audit interceptor, so audit
  records contain the final enforcement decision. The audit interceptor writes
  audit records and request metrics.
- **Security** (`internal/security`) is policy-independent inspection:
  artifacts, detector and OCR interfaces, fail-closed decisions, caching and
  health. `internal/security/mcpguard` maps MCP requests, results, schemas and
  metadata onto that pipeline.
- **Telemetry** provides structured logs, the audit trail, Prometheus metrics
  and the `/events` bus.

### Discovery tools

These are always registered under fixed names:

| Tool | Purpose |
| --- | --- |
| `outpost_list_servers` | Servers, status, protocol, and counts of exposed features |
| `outpost_server_info` | Details and exposed names for one server |
| `outpost_refresh` | Re-discover one server or all ready servers |

`outpost_refresh` is synchronous: it waits for the list operations to finish,
so a following `tools/list` observes the refreshed registry. It returns
`{"refreshed":"all servers"}` or `{"refreshed":"<server>"}`. Refreshing an
unknown or not-ready server returns a tool error.

## Quick start

```sh
# Build the proxy, the example upstream and the detector worker
make build
make example-server
make detector

# Install the pinned prompt-injection model (verified download; once per machine)
./bin/outpost models pull

# Add an upstream server. Transport is inferred from --command/--url.
./bin/outpost server add echo --transport stdio --command "$PWD/bin/echo-server"

# Add an agent identity. The bearer token is printed once.
./bin/outpost agent add claude

# Run the HTTP interface (default 127.0.0.1:8090/mcp)
./bin/outpost serve

# Or serve a single local agent over stdio
./bin/outpost serve --stdio
```

Point an HTTP MCP client at `http://127.0.0.1:8090/mcp` and send
`Authorization: Bearer <token>`. A stdio client launches `outpost serve
--stdio` as its MCP command; stdio has no bearer authentication.

Inspect a running HTTP instance:

```sh
./bin/outpost status                 # health of the running proxy
./bin/outpost logs --follow          # follow the audit trail
curl http://127.0.0.1:8090/health
curl http://127.0.0.1:8090/metrics
```

Outpost stores only token hashes. A lost token cannot be recovered; run
`outpost agent rotate NAME` to issue a new one, then restart Outpost.

## CLI

Commands that read or write configuration accept `--config FILE`; the default
is `$OUTPOST_CONFIG`, then `$XDG_CONFIG_HOME/outpost/config.yaml` (usually
`~/.config/outpost/config.yaml`).

| Command | Description |
| --- | --- |
| `outpost serve [--http ADDR] [--stdio]` | Run the proxy |
| `outpost server add [flags] NAME` | Add an upstream (`--command`/`--url` infers transport) |
| `outpost server list` | List configured upstreams |
| `outpost server remove NAME` | Remove an upstream |
| `outpost server enable NAME` | Enable an upstream |
| `outpost server disable NAME` | Disable an upstream |
| `outpost agent add NAME` | Create an agent and print its token once |
| `outpost agent list` | List agent names |
| `outpost agent rotate NAME` | Replace an agent's token |
| `outpost agent remove NAME` | Remove an agent |
| `outpost status [--endpoint URL]` | Query the running `/health` endpoint |
| `outpost logs [--follow] [--lines N]` | Read or follow the audit trail |
| `outpost models pull [MODEL] [--variant V] [--force]` | Download and verify pinned model artifacts |
| `outpost version` | Print the build version |

`server add` accepts `--arg`, `--env KEY=VALUE`, `--header KEY=VALUE`,
`--dir`, `--restart`, and `--timeout`. Exit codes are `0` for success,
`1` for runtime/configuration failures and `2` for invalid invocations.
`logs --follow` and `logs --lines` are mutually exclusive; Ctrl-C exits
successfully.

## Configuration

Configuration is YAML. Unknown fields, duplicate agent names and multiple YAML
documents are rejected so mistakes fail at startup rather than being silently
ignored. A missing file yields defaults unless a command requires an existing
file.

```yaml
listen:
  http: "127.0.0.1:8090"   # HTTP bind address
  path: "/mcp"             # MCP endpoint path
  stdio: false             # serve over stdin/stdout instead of HTTP

namespace_separator: "__"  # server__tool; letters, digits, _, -, . only

agents:
  - name: claude
    token_hash: "$argon2id$v=19$m=65536,t=3,p=2$..."  # written by agent add

servers:
  filesystem:
    enabled: true
    transport: stdio       # inferred from command if omitted
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: "info"
    dir: ""                # child working directory
    restart: on-failure    # on-failure | always | never
    timeout: 60s           # per forwarded request; default 60s

  remote:
    enabled: true
    transport: http        # inferred from url if omitted
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer ${REMOTE_TOKEN}"
    restart: on-failure
    timeout: 60s

logging:
  level: info              # debug | info | warn | error
  format: json             # json | text
  file: ""                 # optional additional structured-log file
  audit_file: ""           # defaults to audit.jsonl beside the config

metrics:
  enabled: true
  path: "/metrics"

# Prompt-injection inspection is mandatory; there is no enabled switch.
security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    # model_dir: ""          # optional: overrides the model cache
    timeout: 15s
    probe_timeout: 5s
  ocr:                       # optional; disabled means images are blocked
    enabled: false
    command: tesseract
    languages: eng
    timeout: 20s
```

### Environment references

Upstream secrets and paths may use `${VAR}` references. Expansion happens at
runtime, in `command`, `args`, `dir`, `url`, environment values, headers,
`logging.file`, `logging.audit_file`,
`security.prompt_injection.model_dir`, `security.ocr.command` and
`security.ocr.languages`. Only the braced form is expanded; a bare `$VAR` stays
literal. An unset but syntactically valid reference becomes an empty string.

The CLI always writes the **unexpanded** document back to disk, so secrets are
not persisted accidentally. Treat the configuration as a secret store: it is
written with mode `0600`, but it contains token hashes and may contain upstream
credentials.

### Defaults and validation

- HTTP bind `127.0.0.1:8090`, MCP path `/mcp`, metrics path `/metrics`.
- Namespace separator `__`; logging level `info`, format `json`.
- Per-upstream timeout `60s`; restart policy `on-failure`.
- Model `prompt-injection-guard-small` (`fp32`), request timeout `15s`, probe
  timeout `5s`; OCR disabled by default.
- Server names allow letters, digits, `_` and `-`.
- HTTP upstream URLs must be absolute `http`/`https` URLs with a hostname.
- HTTP paths must be static, begin with `/`, and must not collide.
- Agent names are limited to 128 bytes and must be unique.
- `agents: []` makes the HTTP MCP endpoint unauthenticated.

## Runtime behavior

**Startup.** Outpost probes the mandatory detector first and exits if it is
unreachable or does not expose exactly the `SAFE` and `INJECTION` labels. It
then starts all enabled upstream supervisors, waits up to five seconds for them
to become ready, scans upstream metadata, and publishes the registry before
accepting agents. If an upstream is slow or unavailable, Outpost logs a warning
and starts serving anyway; built-in discovery tools remain available. A failure
during the initial feature discovery is treated as a failed connection, so an
upstream is never reported as `ready` with an undiscovered or empty registry.

**Reconnects.** Failed connections and failed initial discoveries retry with
exponential backoff from one to 30 seconds. `restart: never` stops after the
first failure; `always` retries even after a clean child exit; `on-failure` is
the default. HTTP upstreams are also supervised.

**Refreshes.** Upstream list-change notifications trigger an immediate refresh.
A five-minute periodic refresh is a safety net for servers that do not send
notifications. Agents can call `outpost_refresh` for a synchronous refresh.

**Transparency.** Tool calls and prompt requests forward their arguments,
metadata, `inputResponses` and `requestState`. Upstream `input_required`
results are returned to the agent instead of being auto-fulfilled by Outpost.
Resource reads and completions are forwarded with the original names/URIs.
Resource links and embedded resources returned in results are rewritten into
the `outpost://` namespace.

**Caching.** In addition to the MCP list caches, the security inspector keeps a
bounded in-memory cache of classifier verdicts keyed by exact content. It only
avoids repeated detector calls; it never bypasses the detector while detector
health is failing. Agent-facing list operations advertise a 30-second cache TTL;
discovery responses advertise five minutes. Upstream list-change notifications
invalidate the registry and are delivered to agents that support/subscribe to
them. Agents that do not receive unsolicited list-change notifications observe
changes on their next list request.

**HTTP sessions.** The agent-facing Streamable HTTP endpoint runs in stateless
mode. Each request is independent, and bearer authentication is checked per
request by the HTTP middleware. `/events` is a separate operator SSE stream,
not the MCP transport.

## Observability

- **Logs.** Structured `slog` records go to **stdout in HTTP mode** and to
  **stderr in stdio mode**; stdout must remain protocol-only over stdio. When
  `logging.file` is set, the same records are appended there. The parent
  directory of the log file must already exist.
- **Audit trail.** Append-only JSONL, file mode `0600`. It records request and
  response metadata (agent, client, server, method, tool, direction, duration,
  outcome, protocol version and session ID), not full request/response
  payloads. By default it is `audit.jsonl` beside the config file.
- **Metrics.** Prometheus text format at `/metrics` when enabled:
  `outpost_requests_total`, `outpost_request_duration_seconds`,
  `outpost_upstream_up`, `outpost_security_detector_up`,
  `outpost_security_scans_total`, `outpost_security_blocks_total`,
  `outpost_security_findings_total`, `outpost_security_metadata_scans_total`
  and `outpost_security_scan_duration_seconds`. Metrics are process-local and
  reset on restart.
- **Health.** `GET /health` always returns HTTP 200. Read the `status` field:
  `ok`, `starting` or `degraded`. It reports configured/enabled/disabled/ready
  counts and per-upstream discovered feature counts, restarts and the last
  connection/refresh error. It also reports `security.prompt_injection` and
  `security.ocr` status. Security degradation takes precedence over upstream
  readiness in the aggregate status. Disabled upstreams do not affect
  aggregate status.
- **Events.** `GET /events` streams best-effort `upstream.state`, `tool.call`,
  `registry.refresh` and `security.finding` events. Security events identify the
  phase (`request`, `result` or `metadata`), action, category, detector, path
  and content hash; they never contain the flagged content. Slow subscribers
  drop events rather than blocking the proxy.

The discovery tools count only features that were successfully registered on
the agent-facing server. `/health` counts discovered features, which can be
higher after name collisions or schema filtering. Use `outpost_list_servers`
or `outpost_server_info` for the agent-visible view.

## Security

- **Agent authentication.** HTTP agents use static bearer tokens. Each token
  embeds an agent selector and a 256-bit random secret; only a salted Argon2id
  hash is stored. Verification is constant-time per request. If no agents are
  configured, `/mcp` is unauthenticated.
- **Unauthenticated endpoints.** `/health`, `/metrics` and `/events` never
  require bearer authentication, even when agents are configured. Keep
  Outpost bound to loopback or put those paths behind a reverse proxy with
  access control when exposing it beyond localhost.
- **No TLS listener.** Terminate TLS in a reverse proxy if the HTTP interface
  crosses an untrusted network.
- **Prompt-injection inspection.** A local sequence classifier examines all
  text-bearing request, result, error, schema and metadata fields. Content
  findings block the whole request or result; descriptive metadata is replaced
  with a placeholder; names, URIs, schema keys and other structural strings
  quarantine the affected item. Images are OCR'd only when OCR is enabled and
  working; audio, video and other binary content are blocked. See
  [docs/security.md](docs/security.md).
- **No authorization policy.** Every authenticated agent can use every exposed
  upstream tool, prompt and resource. The interceptor seam exists, but per-agent
  policy and sandboxing are not implemented in `0.0.1`.
- **Stdio trust.** Stdio has no bearer authentication; it trusts the local
  process that launches it and the child processes configured as upstreams.

See [docs/security.md](docs/security.md) for the trust model and deployment
notes.

## Known limitations

- Prompt-injection detection is single-turn and probabilistic. It does not
  implement multi-turn semantic detection, taint tracking, per-agent capability
  policy, sandboxing or rate limiting yet.
- Only stdio and Streamable HTTP are supported. Legacy HTTP+SSE and WebSocket
  transports are not exposed.
- MCP protocol versions follow the Go SDK. There is no per-instance version
  configuration, and deprecated roots/sampling/logging features are not
  advertised by Outpost.
- Tool, prompt and resource list changes are relayed, but resource-update
  subscriptions and progress notifications are not proxied to agents.
- Multi-round-trip `input_required` support depends on the negotiated protocol
  revision and the agent's client implementation. Outpost forwards the result;
  it does not fulfill elicitation/sampling requests itself.
- If a background refresh fails, Outpost keeps the last successful tool,
  prompt and resource lists and reports the error; the upstream may still show
  `ready`. Use `outpost_refresh` and the error field when freshness matters.
- `outpost_refresh` with no server argument refreshes only ready upstreams and
  silently skips degraded/stopped ones.
- Resource templates are optional even on resources-capable upstreams. If
  `resources/templates/list` fails, Outpost logs a warning and still exposes
  the upstream's concrete resources.
- `/health` reports discovered counts, not the post-registration exposed view;
  name collisions or invalid schemas can make the agent-visible set smaller.
- Health, metrics and events are unauthenticated; there is no built-in TLS,
  mTLS or custom CA configuration, and no GUI yet.
- The detector, OCR projection, chunking and classifier threshold are fixed in
  code; there is no off switch or per-deployment tuning. Model artifacts are
  pinned by revision, size and SHA-256 and must be installed with
  `outpost models pull`; a real-model test is opt-in, and the automated suite
  uses a fake worker.

## Development

Requires Go `1.26.8` or newer. Building the detector worker additionally
requires Rust and Cargo.

```sh
make build            # bin/outpost, version 0.0.1 by default
make example-server   # bin/echo-server
make detector         # bin/outpost-detector (Rust; needs cargo)
make test             # unit + end-to-end tests
make test-short       # skip e2e tests
make vet
make fmt
make tidy
```

The end-to-end tests build the real binaries and cover HTTP and stdio agent
interfaces, HTTP and stdio upstreams, resource templates and completion,
result URI rewriting, input-required forwarding, list-change propagation and
legacy protocol negotiation. Security tests use a local fake worker and cover
request/result blocking, metadata sanitization and quarantine, health, metrics,
events and startup failure without model artifacts or a working worker.
See [docs/development.md](docs/development.md) for the package layout and
testing notes.

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration reference](docs/configuration.md)
- [Operations](docs/operations.md)
- [Security](docs/security.md)
- [Development](docs/development.md)
- [Changelog](CHANGELOG.md)
