# Security

Outpost `0.4.0` is a bridge with a mandatory, local prompt-injection security
layer, a capability-integrity baseline, fail-closed per-agent capability
authorization, and Linux-first Bubblewrap isolation for stdio upstreams. It is
not a general-purpose sandbox, an argument-level policy engine or a boundary
between mutually distrusting agents that share one upstream identity.
This document describes what is inspected, how findings are enforced, how
upstream capability changes are pinned, how agents are authorized, how stdio
servers are isolated, how upstream credentials and OAuth tokens are handled,
what the detector requires, and where the remaining risk lies.

## Trust boundaries

```
untrusted network
      │
      ▼
 reverse proxy / TLS        (not provided by Outpost)
      │
      ▼
 Outpost HTTP listener      bearer auth for /mcp when agents are configured
      │                    unauthenticated /health, /metrics, /events
      ▼
 Outpost process            same OS user as the operator
      │
      ├── detector worker    ONNX Runtime child process (stdio)
      ├── optional Tesseract OCR (local process)
      ├── credential sources environment variables or operator-managed files
      ├── OAuth token files  0600 JSON, unencrypted, per upstream
      ├── capability files   0600 JSON baseline and pending diff, per upstream
      ├── stdio child        Bubblewrap sandbox; private namespaces and workspace
      └── HTTP upstream     headers, URLs and resolved credentials
```

- The **agent** is authenticated only when at least one agent is configured and
  it connects over HTTP with a valid bearer token. Its verified agent name
  selects an authorization principal and an isolated capability view.
- **Stdio** and **anonymous HTTP** are fixed transport principals. They are
  denied by default and are configured separately from named agents.
- The **operator** controls the config file and therefore every upstream
  command, URL, environment variable and header, as well as credential sources,
  OAuth token files, the installed model artifacts, OCR command and sandbox
  grants. Sandboxing constrains the server process; it does not make an
  untrusted command safe to run as the Outpost account.
- Static **credential sources** (environment variables and files) are trusted
  inputs. Outpost reads them at connection time and never writes their values
  into the config.
- **OAuth token files** are Outpost-owned secrets. They are unencrypted; the
  operating-system account, file mode `0600` and directory permissions are the
  boundary.
- **Capability baselines** are trust inputs owned by the operator. They contain
  raw upstream definitions, not credentials. A local process that can rewrite a
  baseline or the config is already inside the operator boundary.
- The **authorization policy** is an operator-controlled trust input. The
  operator and local CLI remain privileged; the policy constrains agents, not
  the person running Outpost.
- The **upstream** is not trusted to return safe content or to keep its
  advertised capabilities stable. Its definitions are compared with the
  baseline, and its text, metadata, schemas, images and error strings pass
  through inspection before Outpost uses them or forwards them.
- The **detector** is a local worker process trusted to return classifier
  verdicts. It runs as a child of Outpost, speaks newline-delimited JSON over
  stdio and never opens a network port. It sees the text being inspected.
- Stdio mode has no token authentication. The local process that launched
  Outpost and everything it can read is inside the OS trust boundary.

## Stdio sandboxing

Every enabled stdio server runs under Bubblewrap by default. This is a
mandatory, fail-closed boundary: if the backend is unavailable, the startup
probe fails, a path grant cannot be resolved, or the in-sandbox helper cannot
verify its namespaces and security state, Outpost refuses to launch the server.
It never silently falls back to an unrestricted process. The only opt-out is an
explicit `sandbox.mode: off` at the global or server level; Outpost logs a
warning and reports `security.sandbox.status: disabled` in health.

On Linux, `outpost sandbox check` verifies the host before `serve` does the same
probe. Requirements are Bubblewrap `0.6.1` or newer, an unprivileged account
(Outpost refuses to run the sandbox as root), and working unprivileged user
namespaces. The probe runs a real command through the same wrapper and checks:

- unprivileged user, PID, mount, IPC, UTS and (unless `network: host`) network
  namespaces;
- a private `/proc`, `/dev`, `/tmp`, `/run` and `/var`, with a minimal read-only
  view of `/usr`, `/lib*`, `/bin`, `/sbin`, `/nix/store` and selected `/etc`
  files;
- no capabilities (`CapEff=0`), `no_new_privs`, `PR_SET_DUMPABLE=0`, a seccomp
  deny-list and, on Landlock ABI 2 or newer, filesystem rules;
- a clean environment and the absence of the host working directory and
  undeclared host paths.

The sandbox uses a persistent private workspace at
`<config-dir>/sandboxes/<server>` unless the server sets `dir`, in which case
that directory is the working directory and is writable. `sandbox.read` and
`sandbox.write` add explicit absolute host grants; broad or sensitive trees are
rejected. Per-process rlimits bound core dumps, file descriptors, CPU time and
file size. Memory and process count are enforced with a transient systemd user
scope (cgroup v2 `MemoryMax`/`TasksMax`); a server that requests either limit
fails closed when cgroup delegation is unavailable. Writable tmpfs mounts are
size-capped (`/tmp` and `/var/tmp` at 256 MiB, `/dev/shm` at 64 MiB by default).
Per-server non-zero limits override the global defaults.

The sandbox is a containment layer, not a trust decision. The operator still
chooses which command to run and which paths to expose. A writable grant is
writable by the server; secrets in granted files or in the server's resolved
environment are visible to it. `network: host` gives the server the host network
stack, and even `network: none` leaves loopback available inside its private
namespace. There is no built-in hostname allowlist: `network: host` is
all-or-nothing, so enforce egress restrictions outside Outpost when a server
needs network access. Run Outpost and its children as a dedicated
least-privilege user, prefer preinstalled tools over runtime downloads, and keep
grants narrow. Use the detector, capability integrity, authorization and
network-level controls as separate layers.

On non-Linux platforms, `enforce` fails closed at startup. Compatibility
requires an explicit `mode: off`, which is not sandboxed.

## Prompt-injection protection

Protection is mandatory. There is no configuration switch to disable it, and
there is no per-agent bypass. `security.prompt_injection` has deliberate
settings for the model, its artifact precision and timeouts, but no `enabled`
field; the strict YAML loader rejects an unknown `enabled` key.

### Detector and model

Outpost runs inference locally through a bundled Rust worker,
`outpost-detector`, linked against ONNX Runtime. The worker is a child process:
Outpost starts it at startup and exchanges newline-delimited JSON over stdio.
There is no network port, no container runtime and no external inference
service.

| Property | Value |
| --- | --- |
| Default model | `prompt-injection-guard-small` (`Horizon-Labs/prompt-injection-guard-small`) |
| Revision | `0e3774536debbcd71dbb8534ef71451b583853b8` |
| Variant | `fp32` (default) or `int8` |
| Labels | `SAFE`, `INJECTION` |
| Context | 8,192 tokens |
| Threshold | `0.5` |

The larger `prompt-injection-guard-base` model
(`Horizon-Labs/prompt-injection-guard-base`, revision
`495ee67524911c8409f7aec7b5f135b94aef15ea`) can be selected with
`security.prompt_injection.model`.

The threshold is the model-card threshold and is fixed in code. Outpost does
not train, fine-tune, benchmark or calibrate the model in this version. It does
not expose a threshold control. A finding requires the `INJECTION` label with a
score of at least `0.5`; an `INJECTION` result below the threshold is not a
finding. A detector response with any label other than `SAFE` or `INJECTION` is
an inspection failure.

The detector must pass one check at startup: the worker binary starts, loads its
model and answers a `probe` request.

If the check fails, Outpost exits instead of serving without protection. It
checks again every 30 seconds. A failed probe marks the detector degraded and
sets `outpost_security_detector_up` to `0`. A failed content scan also marks the
detector degraded immediately in health, and the gauge follows at the next
probe. Scans fail closed until a probe or scan succeeds. Cached verdicts are not
used while the detector is known to be unhealthy.

### What is inspected

Every text-bearing MCP value that can reach an agent or an upstream is mapped
to one or more inspection artifacts:

- **Requests:** tool names, arguments, prompt names, prompt arguments, resource
  URIs, `_meta`, `inputResponses`, `requestState`, completion references and
  completion argument values.
- **Results:** text content, resource text and links, embedded resources,
  structured content recursively, `_meta`, prompt descriptions and roles,
  completion values, input requests (including elicitation and sampling
  parameters), and `requestState`.
- **Errors:** upstream and transport error strings are scanned as content before
  they are returned or recorded in the audit trail.
- **Server metadata:** server instructions, negotiated protocol version,
  implementation name/title/description/version/website, and upstream error
  strings.
- **Listed metadata:** tool, prompt, resource and resource-template names,
  titles, descriptions, URIs, MIME types, `_meta`, annotations, icons and input/
  output JSON Schemas.

JSON is walked recursively, including object keys and values. Schema strings
under `description`, `title` and `$comment` are treated as descriptive
metadata; structural strings such as property names, `enum`/`const` values,
defaults and `$ref` are treated as structural.

Images are projected to text through local Tesseract OCR when OCR is enabled.
If OCR is disabled or a runtime extraction fails, the image is blocked. Audio,
video and every other binary content type for which Outpost has no extractor
are blocked rather than passed unscanned.

### Enforcement policy

| Context | Finding | Action |
| --- | --- | --- |
| Client request | Any | Block the whole request; the upstream is not called |
| Upstream result | Any | Block the whole result; return a generic policy error |
| Upstream/transport error | Any | Replace the error with a generic policy error |
| Descriptive metadata | Any | Replace the field with `[removed by Outpost security policy]` |
| Structural metadata | Any | Quarantine the item; do not register or expose it |
| Image/binary content | Unscannable | Block the containing result |

Descriptive metadata includes descriptions, titles, schema descriptions,
`$comment`, icon fields, implementation fields and `_meta` strings. Structural
metadata includes tool/prompt/resource names, URIs, template strings, schema
property names, enum/const/default values, `$ref` values and annotation
audience roles. A single structural finding quarantines the whole item.

Content results are never partially forwarded: one finding in any chunk blocks
the entire result. The agent receives a generic `blocked by prompt-injection
security policy`/`result blocked by security policy` message, not the flagged
text or the classifier's reason.

Unknown tool, prompt, resource and completion identifiers are returned as
generic errors. The gateway intercepts unknown identifiers before the SDK's
not-found error, which would otherwise include the raw name or URI.

### Chunking, batching and caching

Long text is split into overlapping chunks of 6,000 runes with 512 runes of
overlap. Chunks are sent to the inspector's detector in batches of 16. The
worker further windows each chunk at 2,048 tokens with 512 tokens of overlap
and caps one request at 256 windows; beyond that the inspection fails closed.
Findings retain the chunk path (for example `params.arguments[0]#chunk-2`) and
a SHA-256 hash of the flagged chunk.

The inspector keeps a bounded in-memory cache of 4,096 verdicts with a 24-hour
TTL. It only avoids repeated calls for identical text. It does not bypass the
detector while health is failing, and it is process-local, so it resets on
restart.

### Fail-closed behavior

- A missing inspector or missing detector is a startup error.
- A detector timeout, transport failure, malformed response, unknown label or
  invalid score is an inspection failure.
- An inspection failure blocks requests and results, and quarantines metadata.
- Unsupported image/binary content is found unscannable and blocked.
- Security degradation takes precedence in aggregate health.
- `/health` reports the detector and OCR states. Error diagnostics are
  truncated to 240 characters and stripped of control characters; flagged
  content is not included.

## Capability integrity

Prompt-injection inspection asks whether content is safe. Capability integrity
asks whether the upstream is still advertising the same protocol surface that
an operator previously trusted. The main threat is a "rug pull": a server that
looks benign when first connected and later changes a tool, prompt, resource,
resource template or its instructions. It also detects ordinary upstream
updates that deserve review.

### What is pinned

For every ready upstream, Outpost canonicalizes and hashes:

- tools: name, title, description, input/output schemas, tool annotations and
  `_meta`;
- prompts: name, title, description, argument definitions and `_meta`;
- resources: URI, name, title, description, MIME type, annotations and `_meta`;
- resource templates: URI template, name, title, description, MIME type,
  annotations and `_meta`;
- server instructions.

Icons, resource sizes and `annotations.lastModified` are excluded. Missing
optional fields and their zero values canonicalize the same way, so map ordering
and process restarts do not create false changes.

Definitions are taken from the raw MCP snapshot **before** prompt-injection
sanitization. Scanner rewrites, placeholder descriptions and quarantined items
therefore cannot change what the baseline records. The ordering is deliberate:
integrity first, then content inspection, then registration. Approval of a
definition does not bypass prompt-injection inspection; the approved definition
must still pass the scanner before an agent can use it.

### Enforcement

The default is `enforce` with `initial_trust: tofu`:

| Situation | Result |
| --- | --- |
| Definition matches the baseline | Exposed, subject to prompt-injection inspection |
| New or changed definition | Quarantined per item; written to the pending report and health/audit/event metrics |
| Server instructions changed | Instructions hidden until approved |
| Baseline item disappeared | Reported as removed; retained in the baseline |
| A capability list failed | That kind is hidden; its baseline items are not reported removed |
| Baseline unreadable, corrupt or missing after first use | All items for that server are hidden and health is degraded |

`mode: observe` records the same changes and exposes all complete definitions.
It is an explicit diagnostic mode for understanding an upstream update; it is
not a silent fallback and it does not bypass integrity errors. Observe mode does
not degrade aggregate health merely because additions/changes are pending, but
errors still degrade it.

`initial_trust: manual` writes no baseline on first discovery. Initial items
are pending and hidden in enforce mode until approved. `tofu` trusts the first
successful discovery; only complete kinds are recorded, and a kind whose list
failed becomes pending when it recovers. A malicious server at first contact is
therefore trusted until reviewed. Use `manual` where first-contact trust is
unacceptable.

### Files and approval

Baselines and pending reports are per-server files beside the config:

```
<config-dir>/capabilities/<server>.json
<config-dir>/capabilities/<server>.pending.json
```

Both are written atomically with mode `0600` in a directory created `0700`. On
Unix, reads reject symlinked, group/other-readable or oversized files, and
writes reject group/world-writable directories. The baseline is the only trust
source; the pending report is operator-facing and is never sent to agents.
Definitions in the baseline may contain upstream-controlled text, so protect it
as sensitive operator data even though it contains no credentials.

Review and approve with the CLI:

```sh
outpost capability status
outpost capability diff SERVER
outpost capability list SERVER
outpost capability approve SERVER --all
outpost capability approve SERVER --item tool:search --item prompt:review
```

Approval recomputes the hash from the definition in the pending report and
refuses a mismatch before updating the baseline. `--item` supports
`tool:`, `prompt:`, `resource:`, `template:` and `server:instructions`; the
first colon separates the kind, so keys may contain further colons. Removed
items cannot be approved away: they stay in the baseline and in the pending
report, preventing a remove-and-readd sequence from silently restoring trust.
There is no command yet to forget a retained baseline item.

Approval takes effect on the next refresh or restart. There is no live admin
socket. `serve` reads the baseline on list-change notifications, the five-minute
periodic refresh, `outpost_refresh` and connection startup. Do not delete
baselines as a routine reset: deleting one and restarting makes the next
inventory first contact again.

### What it does not protect against

A definition hash detects protocol-level additions, removals and material
metadata changes. It cannot detect:

- an upstream that changes what a tool does while keeping its name,
  description, schemas, annotations, `_meta` and instructions unchanged;
- a compromised upstream that reproduces the approved metadata exactly;
- a malicious first-contact server under `initial_trust: tofu`;
- malicious behavior from a stdio child process or an HTTP endpoint after it
  has been approved, including access outside the MCP protocol;
- an operator or local process that can rewrite the config, baseline or
  pending files.

Use the stdio sandbox, network egress controls, independent server integrity
monitoring and least privilege for those risks. Capability integrity is an
integrity check, not an authorization system, a sandbox or a runtime behavior
monitor.

## Per-agent authorization

Authorization answers a different question from prompt-injection inspection and
capability integrity: **may this principal discover and use this capability at
all?** It is always active. There is no disabled mode, and omitting the
`authorization` section denies every upstream capability.

### Principals and views

Outpost builds one isolated MCP server view for:

- every configured agent, keyed by its verified bearer-token agent name;
- the fixed local `stdio` principal;
- the fixed `anonymous` principal, reachable only when no agents are configured.

A verified token that does not map to a configured agent, or any other identity
that cannot be mapped, gets an empty fail-closed view. Authorization identity
comes only from verified token data or the fixed transport principal. It never
comes from `clientInfo`, session IDs, HTTP headers supplied by the agent, or
connection metadata.

Each view owns its registered tools, prompts, resources, templates, discovery
results, list-change notifications and list caches. A capability denied to one
agent remains available to another agent whose policy allows it.

### Matching and precedence

A rule has a `server`, optional `kinds` and optional `names`:

```yaml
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
    allow:
      - server: filesystem
        kinds: [tool]
  anonymous:
    default: deny
```

Kinds are `tool`, `prompt`, `resource`, `template` and `server`. The `server`
kind controls server-level metadata such as instructions, protocol details and
error fields. `names` match the **exposed** names or URIs an agent sees, not
upstream original names:

- `server__tool` and `server__prompt`;
- the exposed resource URI, for example
  `outpost://filesystem/file:///srv/data/report.txt`.

For the `server` kind, use an unnamed rule (optionally with
`kinds: [server]`). A rule that lists names grants only those capabilities, not
server-level metadata such as instructions or capability-integrity state.

`*` is a wildcard within a name. `server: "*"` matches upstream servers but not
the built-in `outpost` server; grant built-ins explicitly. The name `outpost`
is reserved and cannot be an upstream server name.

Evaluation is deny-overrides:

1. any matching deny rule denies;
2. otherwise any matching allow rule allows;
3. otherwise the principal's `default` applies, when set;
4. otherwise the global `authorization.default` applies.

Roles and direct rules are merged. A deny from a role cannot be overridden by a
direct allow. A global `default: allow` is an explicit compatibility escape
hatch and logs a warning; it is not recommended.

### What a denial looks like

Denied capabilities are removed from list, discovery and list-change surfaces.
A call or completion request that references a denied capability returns the
same generic result as an unknown name:

- `outpost: unknown tool`
- `unknown prompt`
- `unknown resource`
- `outpost: unknown completion reference`

`outpost_list_servers` and `outpost_server_info` remain available with an empty
policy, but they report only servers with a visible capability or an explicit
`server` grant. Feature counts reflect the caller's registered view. Upstream
instructions, error metadata and capability-integrity state require a `server`
grant. `outpost_refresh` is not implicitly available; it requires a matching
grant and refreshes only visible servers (a no-argument call limits itself to
ready ones). The global `default: allow` compatibility escape hatch makes the
matching grant implicit for every principal.

### Ordering with other controls

At registration, capability integrity runs first, then metadata
prompt-injection sanitization, then per-principal authorization. Authorization
can never make a quarantined, pending, scanner-blocked or otherwise failed
capability available. At call time, authorization gates the handler before the
mandatory prompt-injection interceptor, so an allowed call is still fully
inspected. An approval under capability integrity means the item may be
exposed, not that every agent is authorized to use it.

### Limitations

- Authorization controls capability exposure and invocation, not tool
  arguments, result content, time, source IP or request rate.
- It does not provide a sandbox or OS-level isolation. Stdio sandboxing is a
  separate transport-layer control; authorization rules do not widen or narrow
  the sandbox policy.
- Upstream credentials and OAuth identity are shared. Authorization does not
  create per-agent upstream identities or token passthrough.
- `stdio` is a separate principal and defaults to deny. The stdio sandbox is
  applied independently of authorization.
- The policy is not a defense against a compromised Outpost process or a local
  process that can edit the config, audit trail or capability files.

## Upstream credentials and OAuth

### Static credentials

Static upstream secrets are declared under `credentials` as an `env` variable
or a `file` source. Servers reference them as `${credential:NAME}` only in
`env` values, `headers` values, `auth.token` and `auth.client_secret`. Any
other position is rejected by validation. Outpost resolves the value when it
builds a connection; the config keeps only the source description.

- A missing or empty static credential for an enabled server is a startup
  error. Disabled servers are not resolved.
- File sources are re-read for each connection attempt. Rotation therefore
  takes effect on reconnect or restart, not on the next tool call.
- Environment sources are read from the Outpost process. Changing one requires
  restarting Outpost.
- Every declared env-backed credential variable is removed from the inherited
  environment of every stdio child, even if that particular child does not
  reference it. Only explicitly referenced values are injected back.
- File credentials should be readable only by the Outpost account. Outpost does
  not enforce a mode on operator-managed static secret files; set `0600` (or
  the platform equivalent) yourself.
- Bearer tokens and OAuth client secrets use a redacting value type in memory.
  Resolved env/header values are passed only to the child environment or the
  HTTP header transport. Outpost does not write any of these values to logs,
  audit records or events.

`auth.type: bearer` requires exactly one credential reference. Outpost sends
`Authorization: Bearer <value>` to the upstream. A custom `Authorization` header
remains supported for backward compatibility when `auth.type` is empty, but it
is not a managed credential and may be persisted in the config.

URL userinfo is converted to a Basic `Authorization` header at transport build
time, and the userinfo is removed from the endpoint before it can appear in
logs. Combining URL userinfo with `auth.type` or an `Authorization` header is
rejected. Prefer explicit `auth` or `headers` over putting passwords in URLs.

### OAuth

For `auth.type: oauth`, Outpost is the OAuth client and owns the resulting
identity. Agents authenticate only to Outpost; upstream access tokens are never
returned to agents, accepted from agents, or passed through to another server.
All agents share the upstream identity in this release.

`outpost auth login` performs discovery, PKCE, optional dynamic client
registration, issuer validation and the authorization-code exchange using the
Go MCP SDK. It binds a loopback callback and prints the authorization URL.
`--no-browser` leaves the URL for a headless operator. `serve` uses only a
non-interactive runtime handler: it never prompts, opens a browser, or starts a
local authorization server. A request that requires interactive
reauthorization makes the upstream degraded; agents receive a generic error and
the operator gets a local hint to run `outpost auth login SERVER`.

Token files:

- One versioned JSON file per OAuth server, under `<config-dir>/oauth/<server>.json`
  by default or at `auth.token_file`.
- Written atomically with mode `0600`; the parent directory is created `0700`.
  On Unix, reads reject files accessible by group or others and writes reject
  group- or world-writable parent directories.
- Contain access and refresh tokens, the resource URL, the client ID, discovery
  endpoints and the token endpoint authentication style. A client secret issued
  by dynamic client registration is also stored so refresh survives a restart.
  A client secret configured through `auth.client_secret` is resolved from its
  external source and is not copied into the token file.
- Not encrypted. Same-user processes, backups and snapshots can read them.
  Protect the account and filesystem; use `outpost auth logout SERVER` to
  remove a token.
- Tied to the configured resource URL and client ID. A mismatch, missing file,
  or unrefreshable token requires a new login.

Refresh happens automatically with a long-lived context. A rotated refresh token
is persisted; if persistence fails, the usable in-memory token is kept and a
warning is logged. Static credentials and OAuth tokens are never included in
audit records, security events or agent-visible errors.

### Headless login

On a machine without a browser, run `outpost auth login --no-browser SERVER`.
The printed loopback URL can be opened on another machine if that machine can
reach the authorization server, but the callback still targets `127.0.0.1` on
the Outpost host. Use SSH port forwarding to make the callback reach the
Outpost listener, or run login on a browser-capable machine and securely copy
the resulting token file into the configured path. The token file is a secret
and must remain `0600`.

## Setup

### Model artifacts and worker

Outpost needs two things installed locally: the detector worker binary and the
model artifacts. Nothing runs in a container and nothing is downloaded at
startup.

`make detector` builds `outpost-detector` with Cargo and copies it into `bin/`.
Outpost locates the worker in this order:

1. `$OUTPOST_DETECTOR_PATH`, if set.
2. `outpost-detector` next to the `outpost` executable.
3. `bin/outpost-detector` under the current directory.

Install the model artifacts once per machine:

```sh
outpost models pull                       # prompt-injection-guard-small, fp32
outpost models pull --variant int8        # smaller quantized weights
outpost models pull prompt-injection-guard-base
```

`models pull` downloads into the user cache directory
(`~/.cache/outpost/models/<model>/<revision>/<variant>` on Linux), verifies
every file against SHA-256 hashes and exact sizes compiled into Outpost, and
installs it atomically. Outpost itself never downloads anything. Re-running
`pull` is cheap: files that still verify are skipped unless `--force` is given,
and a file whose content no longer verifies is re-downloaded.

To use artifacts you manage yourself, point
`security.prompt_injection.model_dir` at a directory containing `model.onnx`
and `tokenizer.json`. The worker reads only those two files.

### OCR

OCR is optional:

```sh
# Debian/Ubuntu example
sudo apt install tesseract-ocr
```

```yaml
security:
  ocr:
    enabled: true
    command: tesseract
    languages: eng
    timeout: 20s
```

If OCR is enabled but the command is unavailable at startup, Outpost exits.
Images are always blocked when OCR is disabled. A runtime OCR failure marks OCR
degraded and blocks affected images; a later successful extraction restores
readiness.

### Configuration

```yaml
security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    # model_dir: /srv/outpost/models/pi-guard-small   # optional override
    timeout: 15s
    probe_timeout: 5s
  ocr:
    enabled: false
    command: tesseract
    languages: eng
    timeout: 20s
  capability_integrity:
    mode: enforce
    initial_trust: tofu
```

See [configuration.md](configuration.md) for the full reference.

## Observability and audit

Outpost emits security findings to logs, `/events`, `/metrics` and the audit
trail. Flagged content is never copied into those records.

- **Logs:** a warning with server, method/tool, phase, category, path, detector,
  label, score and content hash.
- **Capability logs:** warnings with server, kind, an escaped item identifier,
  change, mode and old/new hashes. Definitions are not logged.
- **Authorization logs:** warnings with agent, agent kind, method, server,
  capability kind, escaped item and policy source. Allowed decisions are
  represented by normal request telemetry.
- **`/events`:** `security.finding` events with phase `request`, `result` or
  `metadata`; metadata identifiers are hashed when the item is blocked.
  `capability.change` events carry server, kind, item hash, change, old/new
  hashes, mode and status, never definitions. `authorization.decision` events
  carry agent, agent kind, method, capability kind, server, escaped item,
  decision and policy source.
- **Metrics:** `outpost_security_detector_up`,
  `outpost_security_scans_total`, `outpost_security_blocks_total`,
  `outpost_security_findings_total`,
  `outpost_security_metadata_scans_total`,
  `outpost_security_scan_duration_seconds`, `outpost_capability_pending`,
  `outpost_capability_removed`, `outpost_capability_error`,
  `outpost_capability_changes_total` and
  `outpost_authorization_decisions_total`.
- **Audit:** request/result records may contain a `security` object with the
  decision/action, policy, category, detector, label, score, path, finding
  count, duration, safe diagnostic and `content_sha256` of the flagged chunk.
  The raw flagged text is not stored. Capability audit records contain kind,
  change, mode, status and hashes, not definitions. Denied capability calls add
  an `authorization` object with decision, source, capability kind, server and
  escaped item; allowed calls are covered by the normal request record.

`/health` includes:

```json
{
  "security": {
    "status": "ok",
    "prompt_injection": {
      "status": "ok",
      "detector": "onnx",
      "model": "prompt-injection-guard-small",
      "revision": "0e3774536debbcd71dbb8534ef71451b583853b8",
      "labels": ["INJECTION", "SAFE"],
      "checked_at": "2026-10-20T00:00:00Z"
    },
    "ocr": {
      "status": "disabled",
      "enabled": false
    }
  }
}
```

The model ID and revision come from the installed manifest entry.

## Agent authentication

HTTP requests to `/mcp` use `Authorization: Bearer <token>`. Tokens have the
shape:

```
outpost.<base64url(agent-name)>.<base64url(32-byte-secret)>
```

The agent selector lets the verifier look up one stored hash rather than trying
every credential. The raw secret is generated with `crypto/rand`. Only a salted
Argon2id hash is stored, using parameters embedded in the hash, and verification
uses a constant-time comparison.

Operational properties:

- Tokens are static until rotated or the agent is removed.
- There is no self-service token issuance or expiry policy.
- Removing or rotating an agent requires updating the config and restarting
  Outpost.
- A malformed or unrecognized token receives the same generic rejection.
- When `agents` is empty, `/mcp` is deliberately unauthenticated and uses the
  `anonymous` authorization principal, which is denied by default. Do not
  expose that configuration beyond a trusted local interface.

## Secret storage

Upstream credentials should be declared under `credentials` and referenced as
`${credential:NAME}`. Their values are resolved from environment variables or
files at connection time and are not written back by the CLI. The older
`${VAR}` expansion remains available for non-secret paths and for legacy
headers; expansion happens in memory at runtime.

The config still contains:

- Argon2id hashes of agent tokens
- credential source descriptions, paths and environment variable names
- any literal legacy credentials you chose to write inline
- commands, URLs and paths that may reveal local infrastructure

Treat it as a secret-bearing file. Config saves use a unique temporary file,
mode `0600`, an explicit sync and an atomic rename; the parent directory is
created with mode `0700`. The CLI re-encodes the document, so comments and
manual formatting are not preserved.

Separate secret-bearing files:

- Static credential files (mode controlled by the operator; use `0600`).
- OAuth token files (mode `0600`, parent created `0700`, unencrypted).
- Capability baselines and pending reports (mode `0600`, parent created `0700`;
  raw upstream definitions may contain sensitive text).
- The audit trail (mode `0600` by default) and any structured log file.

The `${credential:NAME}` and `${VAR}` mechanisms protect against accidentally
persisting expanded values through CLI edits. They do not protect against a
process or user that can read the config, the environment, a credential file or
a token file.

## Endpoint exposure

| Endpoint | Authentication | Contents |
| --- | --- | --- |
| `/mcp` | Bearer token if agents are configured | Agent tool/prompt/resource traffic |
| `/health` | None | Status, server names, feature counts, capability state, errors, restarts, security health |
| `/metrics` | None | Request, upstream, security, capability and authorization counters/gauges |
| `/events` | None | Live tool-call, registry, security, capability and authorization events |

The unauthenticated endpoints can disclose server names, tool names, error
strings and activity timing. If Outpost is reachable from an untrusted network,
put all paths behind a reverse proxy and restrict `/health`, `/metrics` and
`/events` at minimum. The MCP endpoint still requires its bearer token unless
`agents` is empty.

Outpost does not provide TLS, mTLS, custom CA configuration or HTTP/2
termination. Terminate TLS at a reverse proxy or keep the listener on loopback.

## What is audited

The audit interceptor writes JSONL records for each forwarded or built-in
request/response. Records include identity, server, method, tool name, direction,
duration, outcome, protocol version and session ID. They intentionally exclude
full arguments, prompt text, resource contents and model/tool output. Security
records add only the metadata and hashes described above. Capability changes and
inventory errors add a `capability` object with kind, change, mode, status and
hashes; pending definitions are not written to the audit trail.

Consequences:

- The audit trail is useful for knowing **who called what and whether it
  worked**, and for correlating a security finding with a request.
- It is not a full content capture system for incident reconstruction.
- Error strings are scanned before being written, but protect the audit file
  accordingly (`0600` by default).
- Upstream stderr can be logged at debug level; avoid putting secrets in child
  diagnostics.

There is no built-in rotation. Apply file-size and retention controls
externally.

## Remaining risks and non-goals

- **Single-turn classification.** The detector examines one piece of text at a
  time. It does not track taint across turns, correlate multiple messages, or
  understand a long multi-step attack. Multi-turn semantic detection is
  deliberately deferred.
- **Probabilistic model.** No classifier is perfect. A false negative can pass
  malicious text; a false positive can block legitimate content. Outpost does
  not tune or benchmark the model in this version.
- **Chunk boundaries.** Long text is split with overlap, but an attack crafted
  across a chunk boundary can still be missed.
- **OCR is not universal.** Images without readable text, adversarial images,
  audio, video and arbitrary binary formats are not inspected. Unsupported
  binary content is blocked, which may reject legitimate use cases.
- **Detector trust.** The detector worker and model artifacts are trusted
  components with access to inspected text. Compromise of the worker binary,
  ONNX Runtime or the model supply chain is outside Outpost's enforcement
  boundary.
- **Definitions, not behavior.** Capability integrity detects additions,
  removals and material advertised-definition changes. It cannot detect an
  upstream that changes runtime behavior while keeping its approved definitions
  unchanged, nor a compromised server that reproduces approved metadata. Use
  sandboxing, egress controls and independent integrity monitoring for those
  threats.
- **First-contact trust.** With the default `initial_trust: tofu`, the first
  successful discovery is trusted automatically. A malicious server present at
  first contact is not detected. Use `manual` trust when this matters.
- **Capability authorization is not argument policy.** Per-agent rules decide
  which tools, prompts, resources, templates and server metadata are visible and
  callable. They do not inspect arguments, results, timing, source IP or rates,
  and they do not provide a sandbox. Approval of a capability means Outpost may
  expose it; each agent still needs a matching allow rule.
- **Shared upstream identity.** Authorization does not create per-agent
  upstream credentials or upstream-side authorization. All agents still act as
  the same upstream identity.
- **Stdio sandbox limits.** The sandbox is Linux-only and depends on Bubblewrap,
  unprivileged user namespaces and the host kernel. It can be explicitly
  disabled with `sandbox.mode: off`; in that case the server runs as an ordinary
  child process with Outpost's user privileges, working directory and
  environment. A writable grant or `network: host` deliberately weakens the
  boundary. The sandbox does not protect against kernel vulnerabilities, a
  compromised Outpost process, an operator-controlled config, or data the
  server is allowed to read.
- **Stdio authorization and sandboxing are separate.** `stdio` is a distinct
  principal and defaults to deny. Sandbox enforcement is independent of whether
  an agent is authorized to call a capability.
- **HTTP upstreams** use Outpost's configured client and headers; there is no
  per-upstream TLS policy or client certificate setting.
- **OAuth token files are unencrypted.** There is no OS keyring, cloud secret
  manager, device authorization grant or Client ID Metadata Document support in
  this release. Same-user compromise, backups and filesystem snapshots can
  disclose tokens.
- **Shared upstream identity.** All agents use the same upstream credential or
  OAuth identity. There are no per-agent upstream credentials and no token
  passthrough. Do not treat upstream authorization as a per-agent boundary.
- **Static credential rotation.** File-backed sources are picked up on the next
  connection attempt; environment-backed values require restarting Outpost.
- **Operator endpoints are unauthenticated** and may reveal metadata. Protect
  them at the network layer.

Use the stdio sandbox and OS-level containment for Outpost itself, restrict
which upstreams are configured, and do not treat Outpost as a boundary between
mutually distrusting agents in this version.

## Deployment checklist

1. Build the detector worker (`make detector`) and install the pinned model
   artifacts (`outpost models pull`).
2. Start Outpost; confirm it logs `prompt-injection security enabled` and
   `/health` reports `security.prompt_injection.status: ok`.
3. Run `outpost sandbox check`; confirm the probe succeeds and `/health`
   reports `security.sandbox.status: ok` with the expected enforced count.
4. Bind HTTP to loopback, or put it behind a TLS reverse proxy.
5. Configure at least one agent before exposing `/mcp` beyond localhost.
6. Protect `/health`, `/metrics` and `/events` at the proxy if their metadata is
   sensitive.
7. Keep the config file mode `0600`; declare static secrets under
   `credentials` and reference them with `${credential:NAME}`. Keep static
   credential files readable only by the Outpost account.
8. Run Outpost and its stdio children as a dedicated, least-privilege user.
9. Install Tesseract only if image content is expected; otherwise leave OCR
   disabled and accept that images are blocked.
10. Keep OAuth token files (`0600`) and their directory (`0700`) on a protected
   filesystem. Include them in backup and access reviews as secrets.
11. Run `outpost auth login` interactively before starting `serve`, or accept a
    degraded upstream until login is complete. Never expect `serve` to prompt.
12. Keep capability baselines and pending reports (`0600`) in a `0700`
    directory. Review `outpost capability diff SERVER` after every upstream
    update, and use `initial_trust: manual` if first-contact trust is not
    acceptable.
13. Keep the audit trail on a protected filesystem and rotate it externally.
14. Define an explicit `authorization` policy for every agent. Keep the default
    `deny`; grant only the servers, kinds and names each agent needs. Review
    denials in the audit trail and `authorization.decision` events.
15. Review upstream instructions, tool descriptions and resource content before
    granting an agent access. Detection supplements, but does not replace,
    upstream selection and OS containment.
16. Rotate or remove agent tokens through the CLI and restart Outpost after a
    suspected leak. Removing an agent also removes its authorization entry. Use
    `outpost auth logout` to remove a compromised upstream token, then
    reauthorize.
17. Update the Go MCP SDK, the ONNX Runtime dependency, the worker and the
    model revision deliberately; behavior and detection quality change with
    them.
