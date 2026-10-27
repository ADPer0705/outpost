# Architecture

Outpost is a process that owns two kinds of MCP connections at once:

- **Agent-facing:** one isolated MCP server view per principal, implemented
  with the Go SDK. Each view exposes Outpost's built-in discovery tools plus
  the upstream features its authorization policy allows.
- **Upstream-facing:** one MCP client per configured server, over stdio or
  Streamable HTTP.

The design goal in `0.4.0` is transparent forwarding with mandatory security
inspection, fail-closed stdio sandboxing, explicit ownership of upstream
credentials, an operator-approved capability baseline and fail-closed per-agent
capability authorization. Names, arguments, metadata, input-required state and
result content are preserved as far as the MCP wire types allow; only names and
resource URIs are deliberately rewritten to avoid collisions, and content that
the security layer refuses is not forwarded. The security design is layered:
generic artifact/detector/OCR primitives live in `internal/security`, MCP-specific
extraction and policy live in `internal/security/mcpguard`, capability
fingerprinting and trust decisions live in `internal/capability`, per-principal
policy compilation and decisions live in `internal/authorization`, and
enforcement is an interceptor that runs before audit. Upstream credentials are
resolved at connection time; OAuth tokens are owned by Outpost and never passed
through to agents.

## Components

| Component | Package | Responsibility |
| --- | --- | --- |
| CLI | `internal/cli` | Parse commands, edit configuration, print status and audit output |
| Configuration | `internal/config` | Load, validate, expand, redact and save YAML |
| Credentials | `internal/credential` | Redacting secret type, `${credential:NAME}` references, env/file sources |
| Credential resolver | `internal/credential/resolver` | Resolve values for one server at connection time; startup preflight; env stripping |
| OAuth | `internal/oauth` | Per-server token store, non-interactive runtime handler, interactive login |
| Capability integrity | `internal/capability` | Canonical definitions, SHA-256 baselines, pending changes, TOFU/manual trust, enforce/observe decisions |
| Authorization | `internal/authorization` | Compile per-principal roles/rules, deny-overrides evaluation, exposed-name glob matching |
| Upstream manager | `internal/upstream` | Supervise connections, discover and cache feature lists, forward requests |
| Transports | `internal/upstream/transport.go` | Build stdio and Streamable HTTP clients; inject credentials/headers; manage child process groups |
| Stdio sandbox | `internal/sandbox` | Build Bubblewrap launches, private workspace and policy; verify namespaces, capabilities, seccomp and Landlock in the helper; apply cgroup limits outside it |
| Router | `internal/router` | Map exposed tool/prompt names and resource URIs back to upstream items |
| Gateway | `internal/gateway` | Per-principal agent-facing MCP server views, policy-filtered reconciliation, forwarding and URI rewriting |
| Interceptors | `internal/interceptor` | Request lifecycle seam; mandatory security enforcement, audit and metrics |
| Security core | `internal/security` | Artifacts, detector/OCR interfaces, fail-closed inspector, cache, health |
| MCP security adapter | `internal/security/mcpguard` | Request/result extraction, schema/metadata walking, sanitization and quarantine |
| Detector worker client | `internal/security/detector/worker` | Supervise the ONNX worker, probe its health, batch classification over stdio |
| Detector worker | `detector/` (Rust) | ONNX Runtime inference, tokenizer windowing, batched classification |
| Model artifacts | `internal/security/models` | Pinned manifest, cache resolution, verified `models pull` downloads |
| OCR adapter | `internal/security/ocr` | Optional local Tesseract image-to-text projection |
| Server wiring | `internal/server` | Startup probe, preflight, HTTP mux, health/metrics/events, shutdown |
| Telemetry | `internal/telemetry` | Logging, audit JSONL, in-process event bus, Prometheus exposition |
| Identity | `internal/agent` | Agent bearer-token verification and Argon2id storage |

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
   checks that no two OAuth servers share a token path, constructs the
   credential resolver and preflights static credentials for enabled servers.
   If any enabled stdio server uses the sandbox, it runs the Bubblewrap probe
   before starting the detector; failure aborts startup. It then resolves the
   installed model artifacts, opens the audit trail and log sinks, and
   constructs the detector worker client, optional OCR extractor, inspector
   and interceptor chain.
3. Outpost starts the detector worker and probes it. The worker must start and
   report exactly `SAFE` and `INJECTION`. Failure is fatal: there is no
   unprotected mode.
4. `Server.Run` starts one supervisor for each enabled upstream. Each stdio
   connection builds a fresh Bubblewrap command, private policy and workspace;
   each HTTP connection resolves headers or OAuth state. Missing or expired
   OAuth tokens degrade the upstream rather than failing startup.
5. Outpost waits up to **five seconds** for every enabled upstream to become
   ready. This makes the first agent `tools/list` include upstream features
   instead of only Outpost's built-ins. If the deadline expires, Outpost logs a
   warning and starts anyway.
6. The gateway compiles the authorization policy, evaluates the raw capability
   inventory against each per-server baseline, quarantines untrusted items,
   scans the remaining server and feature metadata, and reconciles one filtered
   view per principal. Outpost starts either the stdio server or the HTTP
   listener.
7. On cancellation (SIGINT/SIGTERM or EOF on stdio), Outpost shuts down the HTTP
   server, stops upstream supervisors, closes child connections and closes the
   audit/log files.

The readiness wait is bounded; it is not a requirement that every upstream be
healthy. A broken upstream is reported in `/health` and the discovery tools.

## Stdio sandbox

Enabled stdio servers are wrapped in Bubblewrap before they are handed to the
MCP SDK. The effective policy merges the global `sandbox` block with the
server's overrides. `sandbox.Command` resolves the executable and grants,
creates or reuses the private workspace, writes a policy file, and constructs
the mount/namespace arguments. The child command is Outpost's own binary in
hidden `__sandbox-exec` mode; that helper verifies the namespaces, applies
per-process rlimits, Landlock and seccomp, checks capabilities and
`no_new_privs` again, and only then calls `execve` for the upstream. Memory and
PID limits are applied by a transient systemd user scope around the Bubblewrap
launch, so they cover the whole process tree rather than one process.

The policy file contains only the server name, network mode, path rules and
per-process rlimits. Server environment values, resolved credentials and
command arguments stay in the sanitized process environment and argv; they are
never serialized to the policy file. The workspace is
`<config-dir>/sandboxes/<server>` unless `dir` is set. The returned cleanup
function removes the temporary policy directory when the connection closes.

Preflight is deliberately separate from per-connection construction. It runs a
real probe through Bubblewrap and the same helper, which makes a missing
backend, blocked user namespaces, seccomp failure or unusable Landlock a startup
error rather than a later surprise. `sandbox.AnyEnabled` determines whether the
probe is required; explicit opt-outs are reported in health and logs.

## Upstream authentication

Credentials are declared once at the top level and referenced from server
values. The config package validates the reference shape, the allowed fields
and the named declaration without reading any secret. `server.New` then calls
`resolver.Preflight` for enabled servers; missing static values are fatal before
the detector starts. Disabled servers are not resolved.

When a supervisor connects, `buildTransport` calls `resolver.Resolve` for that
server. Each `${credential:NAME}` is dispatched to an `EnvSource` or `FileSource`
at that moment; file sources are re-read so rotation is picked up on reconnect.
For stdio, the resolver also supplies the set of declared env-backed credential
names. `stripEnv` removes all of them from the inherited environment before
`mergeEnv` injects only the values that this server references. For HTTP,
resolved headers are installed through a cloning `http.RoundTripper`; bearer
auth replaces `Authorization` with a resolved token. URL userinfo, when allowed,
is converted to Basic auth and removed from the endpoint before the transport is
created.

OAuth has two distinct paths:

- `outpost auth login` creates a loopback callback listener and an SDK
  `AuthorizationCodeHandler`. The SDK handles protected-resource and
  authorization-server discovery, PKCE, dynamic client registration, issuer
  validation, code exchange and initial refresh. Outpost saves the resulting
  token through the versioned store.
- `serve` constructs a `RuntimeHandler` from the saved token. It never opens a
  browser or prompts. It refreshes with a long-lived context and persists
  rotated tokens. If a request requires interactive authorization, it returns
  `ErrReauthRequired`; the supervisor closes the session, marks the upstream
  degraded and logs only a safe local hint.

Token files are versioned JSON, written atomically with mode `0600` in a
directory created `0700`. They record the resource URL and client ID so a
changed server/client requires re-login. Configured client secrets are resolved
from the credential source and not persisted; dynamic-registration secrets are
stored because they have no external source. Token files are not encrypted and
rely on host and filesystem security.

All agents share the upstream identity. Outpost never accepts an upstream token
from an agent and never passes one through to another upstream.

## Upstream lifecycle

Each `ServerConn` owns its configuration and an independent supervisor loop:

1. Set state to `connecting`.
2. Resolve this server's static credentials, build the transport (with headers,
   bearer auth, or the OAuth runtime handler) and call the SDK client's
   `Connect`.
3. Persist the negotiated protocol version, server info, instructions and
   capabilities.
4. Discover tools, prompts, resources and resource templates (only for the
   capabilities the upstream advertised), preserving per-kind discovery
   failures rather than accepting partial lists.
5. Publish the snapshot and set state to `ready`. Before the gateway exposes
   any of it, raw definitions are compared with the capability baseline and
   trusted items are scanned for prompt injection.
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

## Capability integrity

`internal/capability` owns a trusted baseline and a pending diff per server.
The baseline is stored beside the config at
`<config-dir>/capabilities/<server>.json`; the pending report is
`<server>.pending.json`. Both are written atomically with `0600` permissions in a
`0700` directory. The pending report is not a trust source and is never exposed
to agents.

On each gateway reconciliation, `capability.Manager.Evaluate` receives the raw
`upstream.Snapshot` (tools, prompts, resources, templates, server instructions
and `DiscoveryErrors`). It canonicalizes each material definition, computes
SHA-256 hashes, and compares them with the baseline:

- matching items are trusted;
- new and changed items become `added`/`changed` pending entries and are
  quarantined in `enforce` mode;
- baseline items absent from a complete list become `removed` pending entries
  but stay in the baseline;
- a kind whose discovery failed is excluded from the current inventory and its
  baseline items are not treated as removed;
- an unreadable baseline, duplicate identity or unusable definition fails
  closed for the affected server.

The manager never mutates upstream definitions. Gateway filtering happens before
`mcpguard` sanitization, so the hash always represents what the upstream
advertised, not a scanner rewrite. After filtering, the existing interceptor
and metadata scanner still run on every trusted item.

`initial_trust: tofu` writes the first successful discovery to the baseline;
`initial_trust: manual` leaves it pending until approved. Incomplete kinds are
not recorded by TOFU and become pending when they recover. `enforce` exposes only
trusted items, while `observe` exposes all complete definitions and records the
diff. The CLI edits the baseline; a running `serve` reloads it on the next
refresh. There is no live configuration channel.

The gateway additionally records per-server capability state, logs, metrics,
SSE events and audit records. Enforced pending changes or capability errors
degrade aggregate health. Removed items remain visible as a count but do not by
themselves hide the remaining capabilities.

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

The two discovery tools use fixed names and are registered on every view before
upstream features. `outpost_refresh` is registered only when a matching policy
grant permits it. Upstream items whose exposed name would collide with a built-in
or another upstream item are skipped and logged. Nil items, invalid tool schemas
and invalid resource templates are also skipped rather than taking down the
gateway.

## Gateway reconciliation

On every change, the gateway:

1. Takes an immutable snapshot of every upstream.
2. Evaluates the raw inventory with capability integrity and replaces it with
   the trusted subset (or the complete definitions in observe mode).
3. Scans server-level instructions, implementation metadata and error strings;
   sanitized copies are used by discovery tools and health.
4. Selects only `ready` upstreams and scans every remaining tool, prompt,
   resource and resource-template definition.
5. Drops quarantined items and builds desired maps of names/URIs and their
   fingerprints.
6. Rebuilds the router atomically.
7. For every principal view, filters the desired maps through the compiled
   authorization policy, then removes, adds or replaces its registered items.
8. Publishes a `registry.refresh` event for the operator SSE stream.

Each view is its own `mcp.Server`, so the SDK's list-change notifications and
list caches are scoped to the view. Agents that subscribe receive changes only
for items in their view; older protocol revisions may observe changes only on
their next list request.

## Request paths

### Tool call

```
agent -> gateway.authorizeRequest (per-principal policy; deny is generic and audited)
      -> gateway.rejectUnknown (SDK-level unknown identifiers get a generic error)
      -> gateway.handleTool
      -> router.ResolveTool (unknown identifiers are not echoed)
      -> interceptor.Before (security, then audit)
      -> manager.CallTool -> upstream session.CallTool
      -> result URI rewriting
      -> interceptor.After (security result/error scan, then audit/metrics/event)
      -> agent
```

Authorization runs before the SDK dispatches a known capability; a denied call
never reaches the interceptor or upstream. Allowed calls then pass through the
mandatory security interceptor. The security interceptor is first in the
interceptor chain. Its request decision is in the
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
- Each principal view has its own lock while mutating its SDK registry, so
  add/remove operations cannot interleave and denied items never enter another
  view. The policy and upstream route table are immutable between refreshes.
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
- No multi-turn semantic attack detection, taint tracking, HTTP-upstream
  sandboxing, argument-level authorization or rate limiting. Capability authorization is
  per-agent and fail-closed, but it does not inspect arguments or results.
- No runtime behavior monitoring or attestation behind an approved capability
  definition. Capability integrity compares advertised definitions, not what a
  server does when invoked.
- No removal-approval or baseline-forget workflow yet. Removed baseline items
  are retained deliberately.
- No model training, benchmarking or threshold calibration; the detector runs a
  pinned existing model locally through the bundled ONNX worker.
- No persistent session state for the agent-facing HTTP endpoint.
- No built-in TLS listener or GUI.
- No OS keyring, external secret manager, command credential source, device
  authorization grant or Client ID Metadata Document support.
- No per-agent upstream credentials and no upstream token passthrough. All
  agents share one upstream identity.
- No automatic credential rotation watcher: file sources refresh on reconnect,
  environment sources on restart, and OAuth access tokens through refresh.
