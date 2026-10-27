# Outpost

**Current version: `0.4.0`**

Outpost is an MCP proxy for home labs. It presents many upstream MCP servers
as one MCP server, so an agent can discover and use tools, prompts, resources,
resource templates and completions from a single endpoint.

It is a transparent bridge with a mandatory security layer. Every proxied
request and result passes through one interceptor seam, and every text-bearing
MCP value is inspected by a local prompt-injection classifier before it reaches
an agent or an upstream. Per-agent capability authorization is always active:
each agent sees an isolated view of the upstream registry. Auditing and stdio
sandboxing use the same architecture and do not require rewiring the transports
or routing layer.

## What it does

- Connects to upstream servers over **stdio** or **Streamable HTTP**.
- Serves agents over **stdio** or **stateless Streamable HTTP**.
- Resolves static upstream credentials from environment variables or files at
  connection time, without writing their values into Outpost's config.
- Owns OAuth authorization for protected remote MCP servers: discovery, PKCE,
  dynamic client registration, refresh, and explicit CLI login. Agents never
  receive or forward upstream OAuth tokens.
- Namespaces tools and prompts as `server__name` (configurable separator).
- Exposes resources and resource templates under `outpost://server/...`, and
  rewrites resource URIs returned inside tools, prompts and reads.
- Forwards tool arguments, `_meta`, `inputResponses`, `requestState`, results,
  resource URIs and completion requests.
- Supervises upstream connections and reconnects on failure.
- Pins upstream tool, prompt, resource, resource-template and server-instruction
  definitions to a per-server baseline. New or changed items are quarantined by
  default until an operator reviews and approves them.
- Enforces a fail-closed per-agent capability policy. Denied tools, prompts,
  resources and templates are absent from lists and discovery, and denied calls
  look exactly like unknown names. By default, new configurations and new
  agents start with no upstream capabilities.
- Runs stdio upstreams under a Linux Bubblewrap sandbox by default: private
  namespaces and workspace, no host network, a clean environment, no
  capabilities and fail-closed startup when the backend is unavailable.
- Propagates upstream list changes only to agents whose view contains them.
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
   │            capability integrity (raw definitions)                │
   │            security inspector (local ONNX worker)                │
   └─────────────────────────────────────────────────────────────────┘
                                 │
                     slog · JSONL audit · Prometheus · event bus
```

- **Gateway** builds one agent-facing `mcp.Server` view per principal
  (configured agent, `stdio` or `anonymous`). It exposes built-in discovery
  tools and reconciles each view with the upstream snapshots and that
  principal's authorization policy.
- **Router** maps an exposed name or URI back to `(upstream server, original)`.
  Tools and prompts use `server` + `namespace_separator` + `name`; resources
  use `outpost://server/<original-uri>` with the original URI embedded verbatim.
- **Upstream manager** runs one supervisor per configured server: connect,
  discover capabilities and lists, notify the gateway, watch for list changes,
  and reconnect with backoff according to the restart policy.
- **Stdio sandbox** (`internal/sandbox`) builds the Bubblewrap command, private
  policy and workspace, and verifies namespaces, capabilities, seccomp and
  Landlock in a helper before `exec`. HTTP upstreams are not sandboxed by it.
- **Capability integrity** (`internal/capability`) hashes the raw definitions
  that an upstream advertised, compares them with a per-server baseline, and
  decides which items may reach the gateway. It runs before prompt-injection
  sanitization so scanner rewrites cannot change the recorded identity.
- **Upstream credentials** are declarative sources (`env` or `file`) resolved
  only when a connection is built. OAuth servers use a per-server token file
  and a non-interactive runtime handler; interactive login is a separate CLI
  command and never runs inside `serve`.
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

`outpost_list_servers` and `outpost_server_info` are always registered under
fixed names; their results are filtered to the caller's visible capabilities.
`outpost_refresh` is registered only when a matching grant permits it; the
`server: "*"` wildcard does not cover built-ins.

| Tool | Purpose |
| --- | --- |
| `outpost_list_servers` | Servers, status, protocol, and counts of exposed features |
| `outpost_server_info` | Details and exposed names for one server |
| `outpost_refresh` | Re-discover one visible server or all visible ready servers |

When the caller has a `server` grant, `outpost_list_servers` and
`outpost_server_info` also report `capabilityStatus`, `capabilityMode`,
`capabilityPending` and `capabilityRemoved` for visible upstreams. The built-ins
never expose quarantined definitions or pending reports.

`outpost_refresh` is synchronous: it waits for the list operations to finish,
so a following `tools/list` observes the refreshed registry. It returns
`{"refreshed":"visible servers"}`, `{"refreshed":"no visible servers"}` or
`{"refreshed":"<server>"}`. Refreshing an unknown or hidden server returns the
same tool error as an unknown server. A named refresh of a visible server that
is not ready is attempted and may return `outpost: refresh failed`. Grant it
with a rule such as:

```yaml
authorization:
  agents:
    claude:
      allow:
        - server: outpost
          kinds: [tool]
          names: [outpost_refresh]
```

## Quick start

```sh
# Build the proxy, the example upstream and the detector worker
make build
make example-server
make detector

# Install the pinned prompt-injection model (verified download; once per machine)
./bin/outpost models pull

# Linux: stdio sandboxing requires Bubblewrap >= 0.6.1 and unprivileged user
# namespaces. Install the package, then verify the host probe.
sudo dnf install bubblewrap        # or: sudo apt install bubblewrap
./bin/outpost sandbox check

# Add an upstream server. Transport is inferred from --command/--url.
./bin/outpost server add echo --transport stdio --command "$PWD/bin/echo-server"

# Declare a secret source, then use it for an HTTP upstream. The value is
# resolved at connection time and is never written to the config.
./bin/outpost credential add github --env GITHUB_MCP_TOKEN
./bin/outpost server add github \
  --url https://mcp.example.com/mcp \
  --bearer-credential github

# OAuth-protected upstreams are authorized explicitly, not by serve.
./bin/outpost server add linear --url https://mcp.linear.example/mcp --oauth
./bin/outpost auth login linear       # add --no-browser on a headless host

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

A new agent starts with **no upstream capabilities**. Grant the upstream access it needs
in the config, then restart Outpost so the policy is compiled:

```yaml
authorization:
  default: deny
  agents:
    claude:
      allow:
        - server: filesystem
          kinds: [tool, prompt, resource, template]
        - server: outpost
          kinds: [tool]
          names: [outpost_refresh]
```

`outpost_list_servers` and `outpost_server_info` remain available so an agent
can discover only the servers and capabilities it is allowed to see.

On first successful discovery Outpost records a trust-on-first-use (TOFU)
baseline for each server at `<config-dir>/capabilities/<server>.json`. Later
additions or definition changes are quarantined by default. Review them with
`outpost capability status` and `outpost capability diff SERVER`, then approve
with `outpost capability approve SERVER --all` or `--item KIND:KEY`. Approval
takes effect on the next refresh or restart. Set
`security.capability_integrity.initial_trust: manual` if you do not want the
first discovery trusted automatically.

Inspect a running HTTP instance:

```sh
./bin/outpost status                 # health of the running proxy
./bin/outpost logs --follow          # follow the audit trail
curl http://127.0.0.1:8090/health
curl http://127.0.0.1:8090/metrics
```

For agent identities, Outpost stores only Argon2id token hashes. A lost agent
token cannot be recovered; run `outpost agent rotate NAME` to issue a new one,
then restart Outpost. Upstream static credentials remain at their external
sources; OAuth tokens are kept in separate `0600` per-server token files.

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
| `outpost sandbox check [--json]` | Verify Bubblewrap, namespaces, seccomp, Landlock and the launch probe |
| `outpost agent add NAME` | Create an agent and print its token once |
| `outpost agent list` | List agent names |
| `outpost agent rotate NAME` | Replace an agent's token |
| `outpost agent remove NAME` | Remove an agent |
| `outpost credential add NAME --env VAR` | Declare an environment-backed upstream credential |
| `outpost credential add NAME --file PATH` | Declare a file-backed upstream credential |
| `outpost credential list` | List credential declarations and whether their source is currently available |
| `outpost credential remove NAME` | Remove a credential declaration |
| `outpost auth login [--no-browser] [--timeout D] NAME` | Authorize an OAuth upstream and save its token |
| `outpost auth status [NAME]` | Show OAuth token status without printing tokens |
| `outpost auth logout NAME` | Delete an OAuth token file |
| `outpost capability status [NAME]` | Show capability baseline, pending and removed counts |
| `outpost capability list NAME` | List trusted capability definitions and hashes |
| `outpost capability diff NAME` | Show pending additions, changes and removals |
| `outpost capability approve NAME (--all \| --item KIND:KEY ...)` | Approve additions and changes, then update the baseline |
| `outpost status [--endpoint URL]` | Query the running `/health` endpoint |
| `outpost logs [--follow] [--lines N]` | Read or follow the audit trail |
| `outpost models pull [MODEL] [--variant V] [--force]` | Download and verify pinned model artifacts |
| `outpost version` (`-v`, `--version`) | Print the build version |
| `outpost help [command]` (`-h`, `--help`) | Show the command list or one command's usage |

`server add` accepts `--arg`, `--env KEY=VALUE`, `--header KEY=VALUE`,
`--dir`, `--restart`, and `--timeout`. Stdio servers also accept
`--sandbox-mode enforce|off`, `--sandbox-network none|host`,
`--sandbox-read PATH`, `--sandbox-write PATH`, `--sandbox-inherit-env NAME`, and
`--no-sandbox` (an explicit opt-out). For HTTP upstreams it also accepts
`--bearer-credential NAME`, or `--oauth` with optional `--client-id`,
`--client-secret-credential NAME`, `--scope VALUE`, `--redirect-url URL`, and
`--token-file PATH`. Exit codes are `0` for success, `1` for
runtime/configuration failures and `2` for invalid invocations. `logs
--follow` and `logs --lines` are mutually exclusive; Ctrl-C exits successfully.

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

# Fail-closed capability policy. Omitting this section denies every upstream
# capability; the two discovery tools remain available but filtered.
authorization:
  default: deny
  roles:
    reader:
      allow:
        - server: filesystem
          kinds: [tool, prompt, resource, template]
      deny:
        - server: filesystem
          kinds: [tool]
          names: [filesystem__delete_*]
  agents:
    claude:
      roles: [reader]
      allow:
        - server: outpost
          kinds: [tool]
          names: [outpost_refresh]
  stdio:
    default: deny
  anonymous:
    default: deny

credentials:
  github:
    source: env            # outpost credential add github --env GITHUB_MCP_TOKEN
    name: GITHUB_MCP_TOKEN
  internal-ca:
    source: file           # path is read fresh at each connection
    path: /run/secrets/outpost-ca-token

sandbox:
  mode: enforce            # enforce | off
  network: none            # none = private loopback only | host
  env:
    inherit: [LANG, TZ]    # sandbox gets a clean environment
  limits:
    open_files: 4096
    tmpfs_mb: 256          # /tmp and /var/tmp
    shm_mb: 64             # /dev/shm

servers:
  filesystem:
    enabled: true
    transport: stdio       # inferred from command if omitted
    command: npx           # preinstall/cache the package; network is private by default
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: "info"
    dir: ""                # child working directory; writable when set
    sandbox:
      read: ["/srv/data"]
      write: ["/srv/data"]
    restart: on-failure    # on-failure | always | never
    timeout: 60s           # per forwarded request; default 60s

  github:
    enabled: true
    transport: http        # inferred from url if omitted
    url: "https://mcp.example.com/mcp"
    headers:
      X-Internal-Token: "${credential:internal-ca}"
    auth:
      type: bearer
      token: "${credential:github}"
    restart: on-failure
    timeout: 60s

  linear:
    enabled: true
    transport: http
    url: "https://mcp.linear.example/mcp"
    auth:
      type: oauth          # run: outpost auth login linear
      # client_id: ...     # omit to use dynamic client registration
      # client_secret: "${credential:linear-client-secret}"
      # scopes: [read]
      # redirect_url: "http://127.0.0.1:0/callback"
      # token_file: "oauth/linear.json"  # default beside the config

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
  capability_integrity:
    mode: enforce            # enforce | observe (diagnostic only)
    initial_trust: tofu      # tofu | manual
```

### Environment references

Upstream secrets and paths may use `${VAR}` references. Expansion happens at
runtime, in `command`, `args`, `dir`, `url`, environment values, headers,
`credentials[].path`, OAuth `client_id`, `redirect_url` and `token_file`, plus
`logging.file`, `logging.audit_file`,
`security.prompt_injection.model_dir`, `security.ocr.command` and
`security.ocr.languages`. Only the braced form is expanded; a bare `$VAR` stays
literal. An unset but syntactically valid reference becomes an empty string.

`${credential:NAME}` is separate: it must name a declaration under
`credentials`. It is accepted only in a server's `env` values, `headers`
values, `auth.token` and `auth.client_secret`. Outpost resolves it at
connection time; the value is never written back to the config. A missing
credential for an enabled server is a startup error.

The CLI always writes the **unexpanded** document back to disk. Treat the
configuration as secret-bearing: it is written with mode `0600`, contains token
hashes, and may contain literal legacy `Authorization` headers or other values
you choose to write inline. Prefer `${credential:NAME}` or `${VAR}` references.

### Defaults and validation

- HTTP bind `127.0.0.1:8090`, MCP path `/mcp`, metrics path `/metrics`.
- Namespace separator `__`; logging level `info`, format `json`.
- Per-upstream timeout `60s`; restart policy `on-failure`.
- Stdio sandbox `mode: enforce`, `network: none`, open-file limit `4096`,
  tmpfs cap `256 MiB` for `/tmp` and `/var/tmp`, shared-memory cap `64 MiB`;
  non-zero server limits override global defaults. `sandbox.mode: off` is the
  only opt-out.
- Model `prompt-injection-guard-small` (`fp32`), request timeout `15s`, probe
  timeout `5s`; OCR disabled by default.
- Capability integrity uses `mode: enforce` and `initial_trust: tofu`; baseline
  and pending files live beside the config under `capabilities/`.
- Server names allow letters, digits, `_` and `-`.
- HTTP upstream URLs must be absolute `http`/`https` URLs with a hostname.
- HTTP paths must be static, begin with `/`, and must not collide.
- Credential names allow letters, digits, `_`, `.` and `-`; file sources require
  an absolute path or an expanded `${VAR}` path.
- Bearer auth requires exactly one `${credential:NAME}` reference. OAuth
  supports a pre-registered client or dynamic registration when `client_id` is
  empty; `redirect_url` must be loopback `http`.
- OAuth token files default to `oauth/<server>.json` beside the config and must
  not be shared by two servers.
- Agent names are limited to 128 bytes and must be unique.
- `agents: []` makes the HTTP MCP endpoint unauthenticated.

## Runtime behavior

**Startup.** Before starting the detector, Outpost validates OAuth token paths
and resolves every static credential used by an enabled server. If any enabled
stdio server has sandboxing enforced, it also runs the Bubblewrap preflight and
aborts on failure; there is no silent unsandboxed fallback. A missing
environment variable or unreadable secret file is a startup error. A missing or
expired OAuth token is not: that upstream connects degraded until an operator
runs `outpost auth login`. Outpost then probes the mandatory detector and exits
if it is unreachable or does not expose exactly the `SAFE` and `INJECTION`
labels. It starts all enabled upstream supervisors, waits up to five seconds for
them to become ready, scans upstream metadata, and publishes the registry before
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

**Capability integrity.** Outpost hashes the raw advertised definition of every
tool, prompt, resource, resource template and the server instructions. The
canonical definition includes names, titles, descriptions, schemas, annotations,
`_meta`, URI/template values and instructions, but excludes icons, resource
size and `annotations.lastModified`. Definitions are compared with the
per-server baseline before prompt-injection sanitization.

With the default `mode: enforce`, unchanged items are exposed, while new or
changed items are quarantined per item. A changed instructions block is hidden
until approved. Removed items are reported but kept in the baseline, so an
upstream cannot reset trust by removing and re-adding an item. If a list call is
incomplete, the affected kind is hidden and no removals are inferred for it;
other kinds continue to work. `mode: observe` exposes all complete definitions
and records changes without enforcing them; it is a diagnostic mode, not an
alternative secure default. `initial_trust: tofu` records the first successful
discovery automatically; `initial_trust: manual` requires approval before the
first items are exposed.

Approval via `outpost capability approve` updates the baseline immediately, but
a running Outpost applies it on the next refresh or restart. The pending report
under `capabilities/<server>.pending.json` is operator-facing only and is never
served to agents. A definition hash cannot detect an unchanged definition whose
runtime behavior changed; it detects protocol-level additions, removals and
material metadata changes, not a compromised or malicious upstream.

**Authorization.** Capability integrity and metadata sanitization run first;
per-principal views then admit only allowed items. Outpost builds a separate
MCP server view for each configured agent, for the local `stdio` transport and
for unauthenticated HTTP. A verified token that does not map to a configured
agent gets an empty view. Rules match an upstream server, optional capability
kinds and optional exposed names; deny always wins. Listing,
`server/discover`, list-change notifications and list caches are all scoped to
the view. At call time, authorization gates the handler before the mandatory
prompt-injection interceptor; a denied call returns the same generic unknown
result as a name that does not exist. The built-in `outpost_refresh` tool needs
a matching grant (not the `server: "*"` wildcard) and refreshes only visible
servers. See [docs/configuration.md](docs/configuration.md) and
[docs/security.md](docs/security.md).

**Transparency.** Tool calls and prompt requests forward their arguments,
metadata, `inputResponses` and `requestState`. Upstream `input_required`
results are returned to the agent instead of being auto-fulfilled by Outpost.
Resource reads and completions are forwarded with the original names/URIs.
Resource links and embedded resources returned in results are rewritten into
the `outpost://` namespace.

**Caching.** In addition to the MCP list caches, the security inspector keeps a
bounded in-memory cache of classifier verdicts keyed by exact content. It only
avoids repeated detector calls; it never bypasses the detector while detector
health is failing. Agent-facing list operations advertise a 30-second, private
cache TTL; discovery responses advertise five minutes, also private. Upstream
list-change notifications invalidate the registry and are delivered only to
views whose registries changed. Agents that do not receive unsolicited
list-change notifications observe changes on their next list request.

**HTTP sessions.** The agent-facing Streamable HTTP endpoint runs in stateless
mode. Each request is independent, and bearer authentication is checked per
request by the HTTP middleware. `/events` is a separate operator SSE stream,
not the MCP transport.

**Upstream authentication.** Static credentials are resolved for each
connection attempt: `file` sources are re-read, so rotating the file takes
effect after the upstream reconnects or Outpost restarts. For stdio upstreams,
Outpost removes every declared env-backed credential variable from the inherited
environment, then injects only the variables that server references. For HTTP
upstreams, `auth.type: bearer` sends `Authorization: Bearer <token>`; custom
headers remain available for other schemes. URL userinfo is converted to a
Basic `Authorization` header and stripped from the endpoint, and cannot be
combined with `auth.type` or an `Authorization` header.

OAuth tokens are owned by Outpost. The runtime refreshes them automatically and
persists rotated tokens. A reauthorization failure marks the upstream degraded
and returns a generic error to agents; the operator sees a local hint to run
`outpost auth login NAME`. Upstream credentials and OAuth tokens are never
forwarded to or accepted from agents.

## Observability

- **Logs.** Structured `slog` records go to **stdout in HTTP mode** and to
  **stderr in stdio mode**; stdout must remain protocol-only over stdio. When
  `logging.file` is set, the same records are appended there. The parent
  directory of the log file must already exist.
- **Audit trail.** Append-only JSONL, file mode `0600`. It records request and
  response metadata (agent, client, server, method, tool, direction, duration,
  outcome, protocol version and session ID), not full request/response
  payloads. It also records capability additions, changes, removals and errors
  with kind, status, mode and hashes, never the pending definitions. Denied
  capability calls add an `authorization` object with decision, source,
  capability kind, server and escaped item; allowed requests are already
  represented by the normal record. By default the trail is `audit.jsonl`
  beside the config file.
- **Metrics.** Prometheus text format at `/metrics` when enabled:
  `outpost_requests_total`, `outpost_request_duration_seconds`,
  `outpost_upstream_up`, `outpost_security_detector_up`,
  `outpost_security_scans_total`, `outpost_security_blocks_total`,
  `outpost_security_findings_total`, `outpost_security_metadata_scans_total`,
  `outpost_security_scan_duration_seconds`, `outpost_capability_pending`,
  `outpost_capability_removed`, `outpost_capability_error`,
  `outpost_capability_changes_total` and
  `outpost_authorization_decisions_total`. Authorization metrics are labelled
  by agent, agent kind, capability kind, server, result and policy source.
  Metrics are process-local and reset on restart.
- **Health.** `GET /health` always returns HTTP 200. Read the `status` field:
  `ok`, `starting` or `degraded`. It reports configured/enabled/disabled/ready
  counts and per-upstream discovered feature counts, restarts and the last
  connection/refresh error. Ready upstreams also report
  `capabilityStatus`, `capabilityMode`, `capabilityPending`,
  `capabilityRemoved` and `capabilityError` when relevant. It also reports
  `security.prompt_injection` and `security.ocr` status. Security degradation
  takes precedence over upstream readiness; an enforced capability error or
  pending change degrades aggregate health. Disabled upstreams do not affect
  aggregate status.
- **Events.** `GET /events` streams best-effort `upstream.state`, `tool.call`,
  `registry.refresh`, `security.finding`, `capability.change` and
  `authorization.decision` events.
  Security events identify the phase (`request`, `result` or `metadata`),
  action, category, detector, path and content hash; they never contain the
  flagged content. Capability events identify the server, kind, item hash,
  change, old/new hashes, mode and status; they never contain definitions.
  Authorization events identify the agent, agent kind, method, capability kind,
  server, escaped item, decision and policy source. Slow subscribers drop
  events rather than blocking the proxy.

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
- **Upstream credentials.** Managed static secrets live in environment
  variables or files, not in the config; `${credential:NAME}` values are
  resolved when a connection is built. OAuth token files are per-server JSON, written
  atomically with mode `0600` in a directory created `0700`, and are not
  encrypted. Protect them with OS accounts and filesystem permissions. `serve`
  never prompts or opens a browser; login is an explicit `outpost auth login`.
- **No token passthrough.** Agents authenticate only to Outpost. Outpost owns
  the upstream identity, and all agents share it in this release; there are no
  per-agent upstream credentials.
- **Capability integrity.** Raw upstream tool, prompt, resource,
  resource-template and server-instruction definitions are fingerprinted and
  compared with a per-server baseline before prompt-injection sanitization.
  Additions and material changes are quarantined by default and require
  operator approval. Removed items stay in the baseline. Baseline and pending
  files are mode `0600` inside a `0700` directory; symlinked files and
  group/world-writable directories are rejected. See
  [docs/security.md](docs/security.md).
- **Per-agent authorization.** Capability visibility and calls are governed by
  `authorization`. The policy is always active and defaults to deny. `stdio`
  and `anonymous` are separate principals and are also denied by default. The
  policy does not inspect tool arguments, results, timing, source IP or rates,
  and does not provide a sandbox. See [docs/security.md](docs/security.md).
- **Stdio sandboxing.** Enabled stdio servers run under Bubblewrap by default
  with private user/PID/mount/IPC/UTS/network namespaces, a private `/proc`,
  `/tmp`, `/run`, `/dev` and workspace, a clean environment, no capabilities,
  `no_new_privs`, seccomp and Landlock (when supported). A minimal read-only
  runtime view is always mounted; other host data paths are exposed only through
  explicit `sandbox.read`/`sandbox.write` grants. Startup is fail-closed if
  Bubblewrap is missing or older than `0.6.1`, or if the probe fails. `mode: off`
  is an explicit opt-out reported in health; `network: host` is also explicit.
  See [docs/security.md](docs/security.md).
- **Stdio trust.** Stdio has no bearer authentication; it trusts the local
  process that launches it and the operator-selected sandbox policy. Sandboxing
  does not protect against a compromised Outpost process or hostile kernel.

See [docs/security.md](docs/security.md) for the trust model and deployment
notes.

## Known limitations

- Prompt-injection detection is single-turn and probabilistic. It does not
  implement multi-turn semantic detection, taint tracking or rate limiting.
- Stdio sandboxing is Linux-only and depends on Bubblewrap and unprivileged user
  namespaces. It can be explicitly disabled with `sandbox.mode: off`, in which
  case the upstream runs with Outpost's user privileges and environment. Writable
  grants and `network: host` weaken the boundary. It is not a defense against
  kernel vulnerabilities or a compromised Outpost process.
- Capability integrity compares advertised definitions, not behavior. An
  upstream that changes what a tool does without changing its name, description,
  schema, annotations, `_meta` or instructions is not detected. Sandboxing,
  egress controls and independent server integrity monitoring remain necessary.
- `initial_trust: tofu` trusts the first successful discovery, so a compromised
  server at first contact is trusted until an operator reviews the baseline.
  Use `manual` where that is unacceptable.
- Removed capability items remain in the trusted baseline and in the pending
  report. There is no approve or forget command for removals yet; a re-added
  identical item is trusted, while a changed definition is pending.
- `observe` mode exposes unapproved changes and is intended only for diagnosis.
  It still records pending changes, logs warnings, degrades on errors and keeps
  incomplete kinds hidden.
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
- `outpost_refresh` with no server argument refreshes only ready servers visible
  to the caller; a named refresh can target a visible server even when it is
  degraded or stopped, and reports a refresh error instead of silently
  succeeding.
- Resource templates are optional even on resources-capable upstreams. If
  `resources/templates/list` fails, Outpost logs a warning and still exposes
  the upstream's concrete resources.
- `/health` reports discovered counts, not the post-registration exposed view;
  name collisions or invalid schemas can make the agent-visible set smaller.
- OAuth token files are unencrypted by design. There is no OS keyring, cloud
  secret manager, device authorization grant or Client ID Metadata Document
  support in this release. File permissions and the host account are the
  boundary.
- OAuth login uses a loopback callback. On a headless host, use `--no-browser`
  and SSH port forwarding, or copy the token file from a browser-capable
  machine. `serve` never prompts or opens a browser.
- Upstream OAuth identity is shared by all agents. Per-agent upstream
  credentials and token passthrough are not implemented. Authorization is about
  which Outpost capabilities an agent may use, not which upstream identity it
  uses.
- Static file credentials are re-read on reconnect; environment-backed
  credentials require restarting Outpost to pick up a changed value. OAuth
  access tokens refresh automatically.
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
make build            # bin/outpost, version 0.4.0 by default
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
Credential tests cover env/file sources, reference validation, redaction,
stdio env stripping, bearer headers, URL userinfo conversion and token-store
permissions. A loopback fake authorization server covers OAuth discovery, DCR,
PKCE, issuer validation, login, token persistence and runtime refresh.
Capability tests cover hashing, TOFU/manual trust, additions/changes/removals,
incomplete discovery, observe/enforce behavior, storage permissions, gateway
quarantine and CLI approval. An end-to-end test exercises the default-enforce
quarantine and approval workflow. Authorization tests cover deny precedence,
roles, wildcards, glob names, strict configuration and per-view registration;
an end-to-end test verifies two agents with disjoint tools, generic denials,
filtered discovery, a granted `outpost_refresh` on one agent and its absence on
the other.
See [docs/development.md](docs/development.md) for the package layout and
testing notes.

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration reference](docs/configuration.md)
- [Operations](docs/operations.md)
- [Security](docs/security.md)
- [Development](docs/development.md)
- [Changelog](CHANGELOG.md)
