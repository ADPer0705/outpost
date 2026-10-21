# Architecture

Outpost is a process that owns two kinds of MCP connections at once:

- **Agent-facing:** one MCP server implemented with the Go SDK. It exposes
  Outpost's built-in tools plus the aggregated upstream features.
- **Upstream-facing:** one MCP client per configured server, over stdio or
  Streamable HTTP.

The design goal in `0.0.1` is transparent forwarding with mandatory security
inspection. Names, arguments, metadata, input-required state and result content
are preserved as far as the MCP wire types allow; only names and resource URIs
are deliberately rewritten to avoid collisions, and content that the security
layer refuses is not forwarded. The security design is layered: generic
artifact/detector/OCR primitives live in `internal/security`, MCP-specific
extraction and policy live in `internal/security/mcpguard`, and enforcement is
an interceptor that runs before audit.

## Components

| Component | Package | Responsibility |
| --- | --- | --- |
| CLI | `internal/cli` | Parse commands, edit configuration, print status and audit output |
| Configuration | `internal/config` | Load, validate, expand, redact and save YAML |
| Upstream manager | `internal/upstream` | Supervise connections, discover and cache feature lists, forward requests |
| Transports | `internal/upstream/transport.go` | Build stdio and Streamable HTTP clients; inject headers; manage child process groups |
| Router | `internal/router` | Map exposed tool/prompt names and resource URIs back to upstream items |
| Gateway | `internal/gateway` | Agent-facing MCP server, registry reconciliation, forwarding and URI rewriting |
| Interceptors | `internal/interceptor` | Request lifecycle seam; mandatory security enforcement, audit and metrics |
| Security core | `internal/security` | Artifacts, detector/OCR interfaces, fail-closed inspector, cache, health |
| MCP security adapter | `internal/security/mcpguard` | Request/result extraction, schema/metadata walking, sanitization and quarantine |
| Detector worker client | `internal/security/detector/worker` | Supervise the ONNX worker, probe labels, batch classification over stdio |
| Detector worker | `detector/` (Rust) | ONNX Runtime inference, tokenizer windowing, batched classification |
| Model artifacts | `internal/security/models` | Pinned manifest, cache resolution, verified `models pull` downloads |
| OCR adapter | `internal/security/ocr` | Optional local Tesseract image-to-text projection |
| Server wiring | `internal/server` | Startup probe, HTTP mux, health/metrics/events, shutdown |
| Telemetry | `internal/telemetry` | Logging, audit JSONL, in-process event bus, Prometheus exposition |
| Identity | `internal/agent`, `internal/credential` | Bearer-token verification and Argon2id storage |

## Detector worker

The prompt-injection classifier runs in a Rust worker (`detector/`, binary
`outpost-detector`) linked against ONNX Runtime. Outpost starts it as a child
process and speaks newline-delimited JSON over stdio: `probe` at startup and
every 30 seconds, `classify` for batches of text, and `shutdown` on exit. The
worker loads `model.onnx` and `tokenizer.json` from the resolved model
directory, disables tokenizer truncation, and windows each text at 2,048
tokens with 512 tokens of overlap, capping one request at 256 windows and
failing closed beyond that. It returns one verdict per input: the most
injection-like window wins and ties prefer `INJECTION`. The Go client validates
every response — count, label set, score range and request ID — and treats any
mismatch as an inspection failure.

Model artifacts are pinned in `internal/security/models`: repository revision
and per-file SHA-256 and size. `outpost models pull` verifies and installs
them; Outpost resolves them from the user cache (or a `model_dir` override) at
startup and never downloads anything itself.

## Startup sequence

1. The CLI loads the raw YAML, applies command-line overrides and validates it.
2. `server.New` expands `${VAR}` references, validates the runtime config,
   resolves the installed model artifacts, opens the audit trail and log
   sinks, and constructs the detector worker client, optional OCR extractor,
   inspector and interceptor chain.
3. Outpost starts the detector worker and probes it. The worker must start and
   report exactly `SAFE` and `INJECTION`. Failure is fatal: there is no
   unprotected mode.
4. `Server.Run` starts one supervisor for each enabled upstream.
5. Outpost waits up to **five seconds** for every enabled upstream to become
   ready. This makes the first agent `tools/list` include upstream features
   instead of only Outpost's built-ins. If the deadline expires, Outpost logs a
   warning and starts anyway.
6. The gateway scans server and feature metadata, reconciles the registry once
   more, then Outpost starts either the stdio server or the HTTP listener.
7. On cancellation (SIGINT/SIGTERM or EOF on stdio), Outpost shuts down the HTTP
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
5. Publish the snapshot and set state to `ready`. Before the gateway exposes
   any of it, every metadata field, schema string and server string is scanned.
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
list cannot overwrite a newer registry. Metadata inspection is bounded by a
two-minute context; if the detector cannot complete the scan, affected items
are quarantined rather than exposed unscanned.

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
2. Scans server-level instructions, implementation metadata and error strings;
   sanitized copies are used by discovery tools and health.
3. Selects only `ready` upstreams and scans every tool, prompt, resource and
   resource-template definition.
4. Drops quarantined items and builds desired maps of names/URIs and their
   fingerprints.
5. Rebuilds the router atomically.
6. Removes items that disappeared, adds new items, and replaces definitions
   whose JSON fingerprint changed.
7. Publishes a `registry.refresh` event for the operator SSE stream.

The SDK's list-change notifications are emitted by the underlying MCP server as
items are added or removed. Agents that subscribe receive them; older protocol
revisions may observe changes only on their next list request.

## Request paths

### Tool call

```
agent -> gateway.rejectUnknown (SDK-level unknown identifiers get a generic error)
      -> gateway.handleTool
      -> router.ResolveTool (unknown identifiers are not echoed)
      -> interceptor.Before (security, then audit)
      -> manager.CallTool -> upstream session.CallTool
      -> result URI rewriting
      -> interceptor.After (security result/error scan, then audit/metrics/event)
      -> agent
```

The security interceptor is first in the chain. Its request decision is in the
event before the audit interceptor writes the request record; its result/error
decision is final before the audit record is written. A finding replaces the
agent-visible error with a generic policy error.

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
security, audit and metrics, with `server: outpost` and the built-in tool name.
Their structured content is JSON, and their text content is the same JSON pretty
printed. Server metadata returned by the discovery tools is always the scanned
copy, never the raw upstream snapshot.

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
- Detector calls are bounded by `security.prompt_injection.timeout` (default
  `15s`); health probes use `probe_timeout` (default `5s`). The worker is a
  supervised child process and is restarted if it exits; a detector failure is
  a blocking condition, not a pass-through.
- The verdict cache is a bounded LRU with a 24-hour TTL. It is bypassed for
  cache hits while detector health is false.

## Deliberate non-goals in this version

- No legacy HTTP+SSE, WebSocket or multi-version compatibility shim beyond what
  the Go SDK provides.
- No multi-turn semantic attack detection, taint tracking, sandboxing,
  per-agent capability authorization or rate limiting.
- No model training, benchmarking or threshold calibration; the detector runs a
  pinned existing model locally through the bundled ONNX worker.
- No persistent session state for the agent-facing HTTP endpoint.
- No built-in TLS listener or GUI.
