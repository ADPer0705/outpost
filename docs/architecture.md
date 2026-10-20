# Architecture

Outpost is a process that owns two kinds of MCP connections at once:

- **Agent-facing:** one MCP server implemented with the Go SDK. It exposes
  Outpost's built-in tools plus the aggregated upstream features.
- **Upstream-facing:** one MCP client per configured server, over stdio or
  Streamable HTTP.

The design goal in `0.0.1` is transparency, not policy enforcement. Names,
arguments, metadata, input-required state and result content are preserved as
far as the MCP wire types allow; only names and resource URIs are deliberately
rewritten to avoid collisions.

## Components

| Component | Package | Responsibility |
| --- | --- | --- |
| CLI | `internal/cli` | Parse commands, edit configuration, print status and audit output |
| Configuration | `internal/config` | Load, validate, expand, redact and save YAML |
| Upstream manager | `internal/upstream` | Supervise connections, discover and cache feature lists, forward requests |
| Transports | `internal/upstream/transport.go` | Build stdio and Streamable HTTP clients; inject headers; manage child process groups |
| Router | `internal/router` | Map exposed tool/prompt names and resource URIs back to upstream items |
| Gateway | `internal/gateway` | Agent-facing MCP server, registry reconciliation, forwarding and URI rewriting |
| Interceptors | `internal/interceptor` | Request lifecycle seam; currently audit + metrics |
| Server wiring | `internal/server` | Startup barrier, HTTP mux, health/metrics/events, shutdown |
| Telemetry | `internal/telemetry` | Logging, audit JSONL, in-process event bus, Prometheus exposition |
| Identity | `internal/agent`, `internal/credential` | Bearer-token verification and Argon2id storage |

## Startup sequence

1. The CLI loads the raw YAML, applies command-line overrides and validates it.
2. `server.New` expands `${VAR}` references, validates the runtime config,
   opens the audit trail and log sinks, constructs the upstream manager, the
   gateway and the interceptor chain.
3. `Server.Run` starts one supervisor for each enabled upstream.
4. Outpost waits up to **five seconds** for every enabled upstream to become
   ready. This makes the first agent `tools/list` include upstream features
   instead of only Outpost's built-ins. If the deadline expires, Outpost logs a
   warning and starts anyway.
5. The gateway reconciles the registry once more, then Outpost starts either
   the stdio server or the HTTP listener.
6. On cancellation (SIGINT/SIGTERM or EOF on stdio), Outpost shuts down the HTTP
   server, stops upstream supervisors, closes child connections and closes the
   audit/log files.

The readiness wait is bounded; it is not a requirement that every upstream be
healthy. A broken upstream is reported in `/health` and the discovery tools.

## Upstream lifecycle

Each `ServerConn` owns its configuration and an independent supervisor loop:

1. Set state to `connecting`.
2. Build the transport and call the SDK client's `Connect`.
3. Persist the negotiated protocol version, server info, instructions and
   capabilities.
4. Discover tools, prompts, resources and resource templates (only for the
   capabilities the upstream advertised).
5. Publish the registry and set state to `ready`.
6. Wait for the session to end, or for list-change notifications that trigger a
   refresh pump.
7. On disconnect, keep the last lists for diagnostics but stop exposing them
   because the gateway only exposes `ready` upstreams.
8. Reconnect according to the restart policy, with exponential backoff from one
   to 30 seconds. A connection that stayed up for at least 30 seconds resets the
   backoff.

Initial discovery is part of the connection attempt. If discovery fails, the
session is closed and the supervisor treats it as a failed connection, so the
upstream is never published as `ready` with an empty registry.

The manager serializes refreshes per connection with `refreshMu`. Registry
reconciliation is serialized by the gateway with its own `refreshMu`, so a slow
list cannot overwrite a newer registry.

There is also a five-minute periodic refresh across all connected upstreams, a
safety net for servers that do not emit list-change notifications.

## Routing

### Tools and prompts

With the default separator `__`:

```
upstream: github / create_issue
exposed:  github__create_issue
```

The router is built from the complete list at refresh time rather than by
splitting names. This allows a server name to contain the separator and avoids
ambiguity. Upstream descriptions are prefixed with `[server]` so that agents
can tell where a feature came from even before calling it.

### Resources and templates

```
upstream: file:///srv/data/report.txt
exposed:  outpost://filesystem/file:///srv/data/report.txt
```

The original URI is embedded verbatim after `outpost://<server>/`. Resource
templates use the same scheme, so a template such as
`file:///{+path}` becomes `outpost://filesystem/file:///{+path}`.

When a concrete agent URI matches a registered template regexp, the router
recovers the original URI and forwards the read. Completion requests resolve
the exposed template URI back to the upstream template, then forward the
original template URI.

Result content is rewritten in the opposite direction: resource links,
embedded resources, prompt messages and resource-read contents receive the
`outpost://` prefix for the server that produced them. The rewrite applies to
MCP content objects, not to arbitrary JSON inside `structuredContent`.

### Built-in names

The three built-in tools use fixed names and are registered before upstream
features. Upstream items whose exposed name would collide with a built-in or
another upstream item are skipped and logged. Nil items, invalid tool schemas
and invalid resource templates are also skipped rather than taking down the
gateway.

## Gateway reconciliation

On every change, the gateway:

1. Takes an immutable snapshot of every upstream.
2. Selects only `ready` upstreams.
3. Builds desired maps of names/URIs and their fingerprints.
4. Rebuilds the router atomically.
5. Removes items that disappeared, adds new items, and replaces definitions
   whose JSON fingerprint changed.
6. Publishes a `registry.refresh` event for the operator SSE stream.

The SDK's list-change notifications are emitted by the underlying MCP server as
items are added or removed. Agents that subscribe receive them; older protocol
revisions may observe changes only on their next list request.

## Request paths

### Tool call

```
agent -> gateway.handleTool
      -> router.ResolveTool
      -> interceptor.Before (audit)
      -> manager.CallTool -> upstream session.CallTool
      -> result URI rewriting
      -> interceptor.After (audit, metrics, event)
      -> agent
```

Prompt, resource and completion paths follow the same pattern with their
respective SDK types. The gateway copies `_meta`, `inputResponses` and
`requestState` into the outbound parameters.

### Input-required results

Outpost disables the SDK's client-side multi-round-trip auto-fulfillment for
upstream connections. If an upstream returns a result containing input
requests, Outpost returns it to the agent with its `resultType` and request
state. The agent may retry the same exposed tool with `inputResponses` and
`requestState`; the gateway forwards both upstream. Outpost does not answer
elicitation or sampling requests itself.

### Built-in tools

Built-in tools go through the same interceptor chain as forwarded tools for
audit and metrics, with `server: outpost` and the built-in tool name. Their
structured content is JSON, and their text content is the same JSON pretty
printed.

## Concurrency and failure handling

- A `Manager` has a lifecycle mutex so `Start` is idempotent and `Stop` is
  safe even after the parent context is canceled.
- Each upstream supervisor owns a cancelable context; `Stop` cancels it and
  closes the current session.
- A buffered refresh request channel coalesces bursts of list-change
  notifications for one upstream.
- Gateway reconciliation holds a single lock while mutating the SDK registry,
  so add/remove operations cannot interleave.
- HTTP handlers use the incoming request context; the server enables SDK
  request-cancellation propagation, so a disconnected agent can cancel an
  in-flight upstream request.
- Upstream calls are bounded by the configured per-server timeout (default
  `60s`). Connection establishment and list operations have separate 30-second
  bounds.

## Deliberate non-goals in this version

- No legacy HTTP+SSE, WebSocket or multi-version compatibility shim beyond what
  the Go SDK provides.
- No policy decisions, sandboxing or capability authorization.
- No persistent session state for the agent-facing HTTP endpoint.
- No built-in TLS listener or GUI.
