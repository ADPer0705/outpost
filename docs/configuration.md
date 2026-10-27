# Configuration reference

Outpost reads one YAML document. Unknown fields, duplicate agent names and
additional YAML documents are rejected. A missing file produces defaults for
commands that may create it (for example `server add`); commands that operate
on an existing setup, such as `server remove`, require the file.

## Location and precedence

`--config FILE` wins. Otherwise Outpost uses `$OUTPOST_CONFIG`, then:

```
$XDG_CONFIG_HOME/outpost/config.yaml
```

or `~/.config/outpost/config.yaml` when `XDG_CONFIG_HOME` is unset.

`outpost serve --http ADDR` overrides `listen.http`, and `outpost serve
--stdio` sets `listen.stdio: true`. CLI management commands save the same file
they loaded.

## Top-level fields

```yaml
listen:
  http: "127.0.0.1:8090"
  path: "/mcp"
  stdio: false

namespace_separator: "__"

agents: []

authorization:
  default: deny
  roles: {}
  agents: {}
  stdio:
    default: deny
  anonymous:
    default: deny

credentials: {}

sandbox:
  mode: enforce
  network: none
  env:
    inherit: [LANG]
  limits:
    open_files: 4096

servers: {}

logging:
  level: info
  format: json
  file: ""
  audit_file: ""

metrics:
  enabled: true
  path: "/metrics"

security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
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

### `listen`

| Field | Default | Meaning |
| --- | --- | --- |
| `http` | `127.0.0.1:8090` | HTTP bind address (`host:port`) |
| `path` | `/mcp` | Agent-facing Streamable HTTP path |
| `stdio` | `false` | Serve MCP over stdin/stdout instead of HTTP |

When `stdio: true`, Outpost does not start the HTTP listener or any HTTP
operator endpoints. Use HTTP mode for `/health`, `/metrics` and `/events`.

### `namespace_separator`

Joined between a server name and a tool or prompt name. It may contain letters,
digits, `_`, `-` and `.`. The default is `__`.

### `agents`

Each entry authorizes one HTTP agent:

```yaml
agents:
  - name: claude
    token_hash: "$argon2id$v=19$m=65536,t=3,p=2$..."
```

`name` must be unique, match `[A-Za-z0-9][A-Za-z0-9_.-]*`, and be at most 128
bytes. `token_hash` is an Argon2id PHC string. Generate both with
`outpost agent add NAME`; the raw token is printed once and never stored.

If `agents` is empty, the HTTP MCP endpoint has no authentication. This is
intended only for a loopback/trusted environment.

### `authorization`

Authorization is always active and decides which upstream capabilities each
principal may discover and use. There is no disabled mode. If the whole
`authorization` section is omitted, the global default is `deny` and no upstream
capability is exposed. Outpost's `outpost_list_servers` and
`outpost_server_info` tools remain available but return only what the principal
is allowed to see.

```yaml
authorization:
  # Global fallback. "deny" is the default and the recommended setting.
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
    operator-assistant:
      allow:
        - server: "*"
          kinds: [tool, prompt, resource, template, server]

  agents:
    claude:
      roles: [reader]
      allow:
        - server: outpost
          kinds: [tool]
          names: [outpost_refresh]
    reviewer:
      roles: [reader]
      deny:
        - server: filesystem
          kinds: [resource]
          names: ["outpost://filesystem/*secret*"]

  # The local stdio transport is a separate principal. It is denied by default.
  stdio:
    allow:
      - server: filesystem
        kinds: [tool, prompt, resource, template]

  # Unauthenticated HTTP is reachable only when no agents are configured.
  anonymous:
    default: deny
```

#### Principals

A request is evaluated for exactly one principal:

| Principal | Identity source | Notes |
| --- | --- | --- |
| agent name | Verified bearer-token data | Key under `authorization.agents` |
| `stdio` | Fixed local transport | Configured under `authorization.stdio` |
| `anonymous` | Fixed unauthenticated HTTP | Configured under `authorization.anonymous` |

A verified token that does not map to a configured agent, or any identity that
cannot be mapped to a view, receives an empty fail-closed view. `clientInfo`,
session IDs and connection metadata are never used for authorization. The
operator and CLI are a local privileged identity and are not subject to this
policy.

Each configured agent, `stdio` and `anonymous` gets a separate MCP server view
with its own registered tools, prompts, resources, templates, discovery
results, list-change notifications and caches. A capability denied for one
principal remains visible to another principal whose policy allows it.

#### Rules

A rule contains:

| Field | Required | Meaning |
| --- | --- | --- |
| `server` | yes | Upstream server name, `*` for every upstream, or `outpost` for built-ins |
| `kinds` | no | Any of `tool`, `prompt`, `resource`, `template`, `server`; empty means all kinds |
| `names` | no | Exposed names or URIs; empty means all names; entries may contain `*` |

`names` are matched against the names an agent sees, not upstream original
names:

- tools: `server__tool`
- prompts: `server__prompt`
- resources and templates: the exposed URI, for example
  `outpost://filesystem/file:///srv/data/report.txt`
- `server`: server-level metadata such as instructions, protocol details,
  error fields and capability integrity state. A rule with `names` does not
  grant this kind; use an unnamed rule (optionally with `kinds: [server]`).

A concrete resource read that matches a registered resource template is
authorized with the `template` kind and the requested concrete URI. To
authorize every URI matched by a template, use a rule without `names`; a named
rule is matched against the concrete requested URI. A named tool grant therefore
does not reveal the server's instructions or integrity state; add an unnamed
`server` rule when that is intended.

`server: "*"` matches upstream servers but deliberately does **not** match the
built-in `outpost` server. Grant built-in tools explicitly:

```yaml
allow:
  - server: outpost
    kinds: [tool]
    names: [outpost_refresh]
```

The `outpost` name is reserved for built-ins and cannot be used for an upstream
server.

#### Precedence

Rules and roles are compiled per principal:

1. If any matching `deny` rule exists, the capability is denied.
2. Otherwise, if any matching `allow` rule exists, it is allowed.
3. Otherwise, the principal's `default` applies, when set.
4. Otherwise, the global `authorization.default` applies.

Roles and direct rules are merged; a deny from a role cannot be overridden by a
direct allow. A principal-level `default` can override the global default but
cannot override a matching allow or deny rule.

#### Visibility and denials

Denied capabilities are absent from `tools/list`, `prompts/list`,
`resources/list`, `resources/templates/list`, `server/discover` and list-change
notifications. A call or completion request that names a denied capability
returns the same generic unknown result as one that names something that does
not exist:

- `outpost: unknown tool`
- `unknown prompt`
- `unknown resource`
- `outpost: unknown completion reference`

`outpost_list_servers` and `outpost_server_info` show a server only when its
`server` metadata is allowed or at least one of its capabilities is visible.
Feature counts are the caller's registered view, not the upstream's raw
inventory. Upstream instructions, error metadata and capability-integrity state
require a `server` grant. `outpost_refresh` is registered only when a matching
grant permits it. With no argument it refreshes ready servers visible to the
caller; a named refresh can target a visible server that is not ready.

#### Migration and compatibility

- **Upgrading with an omitted section denies every upstream capability.**
  Add explicit rules after upgrading, or set `authorization.default: allow`
  temporarily. `allow` is an explicit compatibility escape hatch; Outpost logs
  a warning at startup.
- New agents created with `outpost agent add` have no upstream capabilities until a
  matching entry is added. `outpost agent remove` deletes the agent's
  authorization entry. `outpost server remove` deletes rules that reference the
  removed server; `server: "*"` and built-in rules are kept.
- Policy is strict: unknown top-level fields, roles, agents, servers and kinds
  are rejected. Server names must exist in `servers`; role names referenced by
  a principal must exist in `roles`.
- Policy does not inspect tool arguments or results, does not set time, IP or
  rate limits, and does not provide per-agent upstream credentials or a
  sandbox. See [security.md](security.md).

### `credentials`

`credentials` declares where upstream secret values live. It contains source
descriptions, not secret values:

```yaml
credentials:
  github:
    source: env
    name: GITHUB_MCP_TOKEN
  internal:
    source: file
    path: /run/secrets/outpost-internal-token
```

| Field | Source | Meaning |
| --- | --- | --- |
| `source` | both | `env` or `file` |
| `name` | `env` | Environment variable to read |
| `path` | `file` | Secret file path; absolute or containing `${VAR}` |

Names may contain letters, digits, `_`, `.` and `-`, and must start with a
letter or digit. A file source must be absolute or use a `${VAR}` reference; a
relative path is rejected so a working-directory change cannot redirect a
secret. File contents are read afresh for every connection attempt. Trailing
CR/LF is removed, empty files are errors, and the maximum size is 1 MiB.

Reference a declaration with `${credential:NAME}`. References are accepted only
in these value positions:

- a server's `env` values;
- a server's `headers` values;
- `auth.token` for `auth.type: bearer`;
- `auth.client_secret` for `auth.type: oauth`.

References are rejected in names, commands, arguments, URLs, paths, logging,
security settings, OAuth client IDs, scopes and redirect URLs. `auth.token` and
`auth.client_secret` must each be exactly one reference. Outpost resolves
referenced secrets when it builds a connection; it never writes the values back
to the config.

For an enabled server, a missing or empty static credential is a startup error.
For stdio servers, Outpost removes every declared env-backed credential variable
from the inherited process environment before spawning the child, then injects
only the variables that server explicitly references. This prevents an
unrelated credential from leaking into a child environment.

Rotating a file source takes effect on the next connection attempt; restart
Outpost or force a reconnect. Rotating an environment variable requires
restarting Outpost. OAuth tokens refresh automatically.

### `sandbox`

`stdio` upstreams run under Bubblewrap on Linux by default. The sandbox is
fail-closed: if Bubblewrap, user namespaces, the probe, Landlock/seccomp setup or
a required path grant fails, Outpost refuses to start the server. HTTP upstreams
are not sandboxed by this section.

The host needs Bubblewrap `0.6.1` or newer. Run `outpost sandbox check` (or
`outpost sandbox check --json`) to verify the backend, version, user namespaces,
seccomp, Landlock ABI and the real launch probe. Set `OUTPOST_BWRAP` to use a
Bubblewrap binary outside `PATH`.

```yaml
sandbox:
  mode: enforce             # enforce | off
  network: none             # none | host
  env:
    inherit: [LANG, TZ]     # only these host variables are inherited
  limits:
    cpu_seconds: 0          # 0 means unlimited
    file_size_mb: 0
    open_files: 4096
    memory_mb: 0            # cgroup v2 MemoryMax; 0 means unlimited
    processes: 0            # cgroup v2 TasksMax; 0 means unlimited
    tmpfs_mb: 256           # /tmp and /var/tmp
    shm_mb: 64              # /dev/shm

servers:
  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    sandbox:
      mode: enforce         # per-server override
      network: none
      read: ["/srv/data"]
      write: ["/srv/data"]
      limits:
        memory_mb: 512      # non-zero values override the global default
```

| Field | Applies to | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | global, stdio server | `enforce` | `off` is the only opt-out; Outpost logs a warning and health reports `disabled` |
| `network` | global, stdio server | `none` | `none` gives the server a private network namespace with loopback only; `host` shares the host network stack. There is no hostname allowlist |
| `env.inherit` | global, stdio server | minimal locale/terminal vars | Additional host environment variables copied into the sandbox. `PATH`, `HOME`, `TMPDIR`, `XDG_*`, `LD_*`, `DYLD_*` and `OUTPOST_*` are reserved; declared credential source variables are rejected |
| `read` | stdio server only | none | Absolute host paths or files mounted read-only. A missing or unresolvable path prevents that server from launching (it is never started unrestricted) |
| `write` | stdio server only | none | Absolute host paths or files mounted read-write. A missing or unresolvable path prevents that server from launching |
| `limits.*` | global, stdio server | see above | Per-process rlimits for open files, CPU time and file size; cgroup v2 limits for memory and process count; size caps for writable tmpfs. A non-zero server value overrides the global default |

The sandbox always provides a private mount namespace, PID namespace, IPC, UTS,
`/tmp`, `/run`, `/dev`, `/proc` and `/var`, plus a minimal read-only view of the
system runtime (`/usr`, `/lib*`, `/bin`, `/sbin`, `/nix/store` and selected
`/etc` files). The server sees no host network by default, a cleared environment,
no capabilities, `no_new_privs`, a seccomp deny-list and (when the kernel
supports ABI 2 or newer) Landlock filesystem rules. `/tmp` and `/var/tmp` are
size-capped by `limits.tmpfs_mb` (default 256 MiB), and `/dev/shm` by
`limits.shm_mb` (default 64 MiB).

`memory_mb` and `processes` are enforced with a transient systemd user scope
(cgroup v2 `MemoryMax` and `TasksMax`). They require a working `systemd --user`
manager and delegated memory/pids controllers; if those are unavailable, a
server that requests either limit refuses to start. `cpu_seconds`,
`file_size_mb` and `open_files` remain per-process rlimits. `outpost sandbox
check` reports whether the cgroup path is available.

The working directory is the server's `dir` when set, otherwise
`/home/sandbox`. A configured `dir` is mounted read-write automatically; it must
be an existing directory, and broad system directories or the home directory
itself are rejected. Without `dir`, Outpost creates a private workspace at
`<config-dir>/sandboxes/<server>` and mounts it at `/home/sandbox`; it is
persistent across restarts but isolated from other servers. `read` and `write`
grant additional host paths explicitly. `read` and `write` cannot grant `/`,
`/proc`, `/sys`, `/dev` or `/run`; broad trees such as `/etc`, `/home`, `/var`,
`/tmp`, `/usr` and `/root` are rejected for writes, and sensitive paths such as
`/etc/shadow`, `/etc/ssh` and `~/.ssh` are rejected for reads.

`write` also makes a path readable. If the same path appears in both `read` and
`write`, the write grant wins. `${VAR}` references are expanded before the
sandbox is built, so a grant must resolve to an existing absolute path.
Commands installed below the operator's home (for example `~/.local/bin`) are
not auto-mounted with their surrounding runtime prefix; add an explicit
`sandbox.read` grant or use `dir` for that project.
Environment values from a server's `env` block are still injected after the
clean environment; `${credential:NAME}` values are resolved at connection time
as usual. They are never written to the sandbox policy file or Bubblewrap
command line. Loader-control variables (`LD_*` and `DYLD_*`) are rejected for a
sandboxed server because they could affect the Bubblewrap process before the
sandbox is established.

Do not grant a server write access to Outpost's config, capability, audit or
OAuth-token state. Outpost rejects writable grants that cover its main config
file, executable or Bubblewrap launcher, but sibling state files still require
operator care.

`network: host` is needed for servers that download packages or call a remote
service themselves. Prefer preinstalling the server and keeping `none`. `npx`
with a package that is not already cached cannot download under `none`; either
install it outside the sandbox or explicitly set `network: host` for that
server.

On non-Linux platforms the default is also `enforce`, so startup fails closed.
Outpost also refuses to run the sandbox as root; run it as a dedicated,
unprivileged account. Use a global or per-server `mode: off` only when you accept
that the process runs with Outpost's user privileges and environment. The opt-out
is visible in logs and in `/health`
(`security.sandbox.status: disabled`).

### `servers`

Servers are keyed by name. Names may contain letters, digits, `_` and `-`, must
start with a letter or digit, and are embedded in resource URIs.

```yaml
servers:
  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: info
      # API_KEY: "${credential:filesystem-token}"
    dir: ""
    sandbox:
      network: none
      read: ["/srv/data"]
      write: ["/srv/data"]
    restart: on-failure
    timeout: 60s

  remote:
    enabled: true
    transport: http
    url: "https://mcp.example.com/mcp"
    headers:
      X-Tenant: "${TENANT_ID}"          # ${VAR} expansion
      # X-Internal-Token: "${credential:internal-token}"
    auth:
      type: bearer
      token: "${credential:remote-token}"
    restart: on-failure
    timeout: 60s

  oauth-remote:
    enabled: true
    transport: http
    url: "https://mcp.example.net/mcp"
    auth:
      type: oauth
      # client_id: "pre-registered-client"
      # client_secret: "${credential:oauth-client-secret}"
      # scopes: ["read", "offline_access"]
      # redirect_url: "http://127.0.0.1:0/callback"
      # token_file: "oauth/oauth-remote.json"
    restart: on-failure
    timeout: 60s
```

| Field | Applies to | Notes |
| --- | --- | --- |
| `enabled` | all | Disabled servers are counted in health but not connected or exposed |
| `transport` | all | `stdio` or `http`; inferred from `command` or `url` when omitted |
| `command` | stdio | Executable to spawn |
| `args` | stdio | Argument array |
| `env` | stdio | Additional environment variables, overlaid on the sandbox's clean environment |
| `dir` | stdio | Child working directory; mounted read-write inside the sandbox |
| `sandbox` | stdio | Per-server sandbox policy; see [`sandbox`](#sandbox) |
| `url` | http | Absolute `http://` or `https://` Streamable HTTP endpoint |
| `headers` | http | Headers added to every upstream HTTP request |
| `auth` | http | Structured authentication; see below |
| `restart` | supervised | `on-failure`, `always` or `never`; default `on-failure` |
| `timeout` | all | Per forwarded request; `60s` when omitted |

HTTP URLs must be absolute, use `http` or `https`, and include a hostname.
Values containing `${VAR}` references are accepted while the on-disk document
is validated, then checked again after expansion when Outpost starts.

`restart` affects the supervisor for both transports and is passed through by
`server add` for HTTP and stdio servers alike.

`timeout` accepts a Go duration string (`60s`, `1m30s`) or a number of seconds.
It bounds a single forwarded tool, prompt, resource or completion request; it
does not bound initial connection or list discovery, which use separate
30-second internal limits. Negative and out-of-range durations are rejected.

`env` values are added to the child environment. With the sandbox enabled they
are overlaid on a minimal clean environment rather than Outpost's full
environment; use `sandbox.env.inherit` for any additional host variables.
Existing keys are replaced; new keys are appended in sorted order. Declared
env-backed credentials are stripped from the inherited environment first; only
variables referenced by this server are injected. `LD_*` and `DYLD_*` server
values are rejected while the sandbox is enforced. With `sandbox.mode: off`,
`env` is overlaid on Outpost's environment as before.

#### `auth`

`auth.type` selects structured upstream authentication. An empty `auth` block
means no built-in authentication; `headers` can still carry a custom
`Authorization` value for backward compatibility, but structured auth is
preferred. `auth.type` cannot be combined with URL userinfo or an
`Authorization` header.

`type: bearer`:

```yaml
auth:
  type: bearer
  token: "${credential:remote-token}"
```

`token` must be exactly one `${credential:NAME}` reference. Outpost sends
`Authorization: Bearer <resolved value>`. The value is resolved at connection
time and is not persisted in the config or in OAuth token files.

`type: oauth`:

```yaml
auth:
  type: oauth
  # client_id: "pre-registered-client"
  # client_secret: "${credential:oauth-client-secret}"
  # scopes: ["read", "offline_access"]
  # redirect_url: "http://127.0.0.1:0/callback"
  # token_file: "oauth/remote.json"
```

| Field | Meaning |
| --- | --- |
| `type` | Must be `oauth` when this block is present |
| `client_id` | Optional pre-registered client ID. When omitted, Outpost uses dynamic client registration |
| `client_secret` | Optional exactly-one `${credential:NAME}` reference; requires `client_id` |
| `scopes` | Optional list of scope tokens. When empty, Outpost uses the server's discovered scopes |
| `redirect_url` | Optional loopback HTTP callback for `outpost auth login`; query/fragment and non-loopback hosts are rejected. `http://127.0.0.1:0/callback` selects a free port |
| `token_file` | Optional per-server token path. Relative paths are relative to the config directory; default `oauth/<server>.json` |

OAuth discovery, PKCE, dynamic client registration, issuer validation, token
refresh and step-up reauthorization are handled by the Go MCP SDK. Login is
always explicit:

```sh
outpost auth login remote
outpost auth login --no-browser remote   # print the URL instead of opening a browser
outpost auth status
outpost auth logout remote
```

`serve` never prompts and never opens a browser. If the token file is missing,
expired without a refresh token, or does not match the configured resource or
client ID, that upstream is degraded; run `auth login` and reconnect or restart
Outpost. A successful refresh is written back to the token file automatically.

Token files are versioned JSON, mode `0600`, in a directory created `0700`, and
are replaced atomically. They are not encrypted: file permissions and the host
account are the boundary. They contain access/refresh tokens, discovery
endpoints, the client ID, and a dynamically registered client secret when one
was issued. A configured `auth.client_secret` is resolved from its external
source for each refresh and is not copied into the token file.

Two OAuth servers may not share a token file. The check includes defaults and
explicit `token_file` values. `auth login` creates the token file and parent
directory as needed, but refuses to write through a group- or world-writable
directory.

URL userinfo is supported only for HTTP servers without `auth.type` or an
`Authorization` header. At transport build time Outpost converts
`https://user:password@host/mcp` to a Basic `Authorization` header and removes
the userinfo from the endpoint so it does not appear in logs or error messages.
Do not use URL userinfo with OAuth or bearer auth.

### `logging`

| Field | Default | Meaning |
| --- | --- | --- |
| `level` | `info` | `debug`, `info`, `warn`/`warning`, or `error` |
| `format` | `json` | `json` or `text` |
| `file` | empty | Optional additional log file |
| `audit_file` | empty | Audit JSONL path; empty means `audit.jsonl` beside the config |

Process logging goes to **stdout in HTTP mode** and **stderr in stdio mode**.
When `file` is set, the same structured records are also appended there. The
parent directory of `logging.file` must already exist; the audit trail's parent
directory is created automatically.

`audit_file` is independent of `file`: `logs` reads the audit trail, not the
structured process log.

### `metrics`

```yaml
metrics:
  enabled: true
  path: "/metrics"
```

Metrics are served only in HTTP mode. `/health`, `/metrics` and `/events` are
unauthenticated operator endpoints. A metrics path collision with `/mcp`,
`/health` or `/events` is rejected at startup.

### `security`

Prompt-injection inspection is mandatory. There is deliberately no `enabled`
field under `prompt_injection`; strict YAML parsing rejects one. Outpost starts
the detector worker, verifies its labels and exits if the model, the worker or
the probe is missing.

```yaml
security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    # model_dir: ""            # optional: overrides the model cache
    timeout: 15s
    probe_timeout: 5s
  ocr:
    enabled: false
    command: tesseract
    languages: eng
    timeout: 20s
  capability_integrity:
    mode: enforce              # enforce | observe
    initial_trust: tofu        # tofu | manual
```

| Field | Default | Meaning |
| --- | --- | --- |
| `prompt_injection.model` | `prompt-injection-guard-small` | Pinned classifier from Outpost's manifest (`prompt-injection-guard-small` or `prompt-injection-guard-base`) |
| `prompt_injection.variant` | `fp32` | Artifact precision: `fp32` or `int8` |
| `prompt_injection.model_dir` | empty | Override the model cache with a directory containing `model.onnx` and `tokenizer.json` |
| `prompt_injection.timeout` | `15s` | Timeout for one classifier request |
| `prompt_injection.probe_timeout` | `5s` | Timeout for startup and periodic worker probes |
| `ocr.enabled` | `false` | Enable local Tesseract image projection |
| `ocr.command` | `tesseract` | Tesseract executable resolved through `PATH` or an absolute path |
| `ocr.languages` | `eng` | Tesseract language argument (for example `eng+deu`) |
| `ocr.timeout` | `20s` | Timeout for one OCR invocation |
| `capability_integrity.mode` | `enforce` | `enforce` quarantines untrusted items; `observe` records changes but exposes them |
| `capability_integrity.initial_trust` | `tofu` | `tofu` trusts the first successful discovery; `manual` requires approval of every initial item |

`model` must name a model in Outpost's manifest and `variant` must exist for
it. `model_dir` is expanded from `${VAR}` references at runtime.

Model artifacts are installed explicitly with `outpost models pull`; Outpost
never downloads models at startup, and missing artifacts are a startup error.
See [security.md](security.md).

The detector must report exactly the `SAFE` and `INJECTION` labels. Outpost
uses the model-card threshold of `0.5`; the threshold, labels, chunk size,
cache size and OCR projection are not configurable.

If OCR is disabled, images are blocked rather than passed unscanned. If OCR is
enabled but the configured command is unavailable at startup, Outpost exits
with a configuration error. A runtime OCR failure marks OCR degraded and blocks
the affected images. Unsupported audio, video and other binary content is also
blocked. OCR reads image bytes from stdin and does not create temporary files.

## Capability integrity

Capability integrity records the raw definitions advertised by each upstream
and quarantines definitions that are not in that server's trusted baseline.
It covers tools, prompts, resources, resource templates and server
instructions. It does not grant authorization or enforce argument policy; see
[security.md](security.md).

Defaults:

```yaml
security:
  capability_integrity:
    mode: enforce
    initial_trust: tofu
```

| Mode | Behavior |
| --- | --- |
| `enforce` | Expose only unchanged baseline items. New and changed items are hidden per item. Capability errors and enforced pending changes degrade `/health`. |
| `observe` | Record and report changes but expose all complete definitions. Diagnostic only; do not use it as an alternative secure default. |

| Initial trust | Behavior |
| --- | --- |
| `tofu` | The first successful discovery is written to the baseline and trusted. Only complete kinds are recorded; an incomplete kind becomes pending when it recovers. |
| `manual` | No baseline exists yet; new items are pending until approved. Approving them creates the baseline. |

Baseline and pending files live beside the config file:

```
<config-dir>/capabilities/<server>.json
<config-dir>/capabilities/<server>.pending.json
```

The baseline is the trust source. The pending report is an operator-facing
diff written by `serve`; agents never receive it. Both are JSON files written
atomically with mode `0600` in a directory created `0700`. On Unix, Outpost
rejects group/other-readable files, symlinked files and group/world-writable
directories. The baseline contains raw upstream definitions and may include
upstream-controlled text; protect it as sensitive operator data. It does not
contain credentials or OAuth tokens.

Definitions are canonicalized before hashing. Material fields include names,
titles, descriptions, schemas, annotations, `_meta`, resource URIs/templates,
MIME types and server instructions. Icons, resource sizes and
`annotations.lastModified` are excluded. Definitions are fingerprinted before
prompt-injection sanitization, so a scanner rewrite cannot make an unchanged
upstream item look new.

### Review and approval

```sh
outpost capability status
outpost capability status SERVER
outpost capability list SERVER
outpost capability diff SERVER
outpost capability approve SERVER --all
outpost capability approve SERVER --item tool:search --item prompt:review
```

`capability status` shows baseline item count, pending additions/changes,
removed count and status. `capability list` shows trusted item kinds, keys and
SHA-256 hashes. `capability diff` prints old and new definitions for pending
changes, with terminal control characters escaped and long output truncated.
`capability approve` recomputes every selected definition hash from the pending
document before writing the baseline, then removes or rewrites the pending
report.

Approval requires exactly one of `--all` or one or more `--item KIND:KEY`
selectors. `--item` supports `tool:`, `prompt:`, `resource:`, `template:` and
`server:instructions`. Keys can contain colons; the first colon separates the
kind. A removed item cannot be approved away: removals stay in the baseline and
the pending report so a remove-and-readd sequence cannot silently reset trust.
There is no command yet to forget a retained baseline item.

A running `serve` reads the baseline on its next refresh (list-change
notification, five-minute periodic refresh, `outpost_refresh` tool or restart).
There is no live admin socket. If the baseline is corrupt or unreadable, a
permission check fails or the baseline disappears after first use, capability
integrity fails closed and `/health` reports an error. A corrupt pending report
affects CLI review but not the trusted baseline; the next refresh rewrites it.
Deleting the baseline and restarting treats the next observed inventory as first
use, so do not use deletion as a routine trust reset.

### Incomplete discovery

If a list call fails or returns only a partial list, Outpost discards the
partial list for that kind, hides that kind for the server and does not report
its baseline items as removed. Other kinds continue to be exposed based on
their own discovery. This prevents a transient upstream failure from erasing
trust or exposing stale capabilities. Incomplete discovery and storage errors
degrade health.

### Limitations

A definition hash detects protocol-level additions, removals and material
metadata changes. It cannot detect an upstream whose unchanged tool definition
now behaves differently, nor a compromised server that keeps its advertised
metadata stable. It also cannot prevent a malicious first-contact server under
`tofu`. Use sandboxing, network egress controls, independent server integrity
monitoring and `initial_trust: manual` where the risk requires them.

## Environment references

Only the braced form is expanded:

```yaml
command: "${MCP_BIN}"
url: "https://${MCP_HOST}/mcp"
headers:
  Authorization: "Bearer ${REMOTE_TOKEN}"
```

Rules:

- `${NAME}` expands when `NAME` matches `[A-Za-z_][A-Za-z0-9_]*`.
- A bare `$NAME` is left unchanged.
- A malformed reference (missing `}` or an invalid name) is left unchanged.
- A valid reference to an unset variable expands to an empty string.
- Expansion applies to `command`, `args`, `dir`, `url`, `env` values,
  `headers`, `credentials[].path`, `auth.client_id`, `auth.redirect_url`,
  `auth.token_file`, `logging.file`, `logging.audit_file`,
  `security.prompt_injection.model_dir`,
  `security.ocr.command` and `security.ocr.languages`.
- The CLI saves the original, unexpanded document. It never writes expanded
  secrets back to disk.

`${credential:NAME}` is a separate credential reference, not an environment
reference. It is resolved only in the allowed value positions listed under
`credentials`, after `${VAR}` expansion and after the config is validated.

If an expanded value is empty in a required field, validation fails at startup
(for example a stdio server with an empty `command`). An unresolved credential
reference in a disallowed field is a configuration error.

## File permissions and saving

Config saves are atomic (write a unique temporary file, set mode `0600`, sync,
then rename). The parent directory is created with mode `0700` if needed. Treat
the file as secret-bearing: it contains token hashes and may contain literal
legacy credentials you chose to write inline. Prefer `${credential:NAME}` or
`${VAR}` references.

Static credential files are operator-managed and should be readable only by the
Outpost account (for example mode `0600`). OAuth token files are created with
mode `0600`; their directory is created with `0700`, and Outpost rejects token
files readable by group or others on Unix. Token files are unencrypted and
should be included in host backup and permission reviews as secrets.
Capability baselines and pending reports are written with mode `0600` in a
`0700` directory and are rejected if group/world-readable, symlinked or stored
in a group/world-writable directory. They contain raw upstream definitions, not
credentials.

CLI saves re-encode the document with YAML marshaling. Comments and manual
formatting are not preserved, so keep a commented copy or manage the file with
your own tooling if those matter.

## Minimal examples

### A local stdio upstream over HTTP to agents

```yaml
listen:
  http: "127.0.0.1:8090"
  path: "/mcp"

agents:
  - name: desktop
    token_hash: "$argon2id$v=19$m=65536,t=3,p=2$..."

authorization:
  default: deny
  agents:
    desktop:
      allow:
        - server: echo
          kinds: [tool, prompt, resource, template]

servers:
  echo:
    enabled: true
    transport: stdio
    command: "/opt/outpost/bin/echo-server"
    restart: on-failure
    timeout: 30s

security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    timeout: 15s
    probe_timeout: 5s
```

### A single stdio agent

```yaml
listen:
  stdio: true

authorization:
  default: deny
  stdio:
    allow:
      - server: filesystem
        kinds: [tool, prompt, resource, template]

servers:
  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    sandbox:
      read: ["/srv/data"]
      write: ["/srv/data"]

security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    timeout: 15s
    probe_timeout: 5s
```

No agent token is needed in stdio mode. The client that launches Outpost is
trusted by the operating system, not authenticated by Outpost. Authorization is
still active: `stdio` is a separate principal and defaults to deny, so the
example above grants the filesystem capabilities it needs. The server still
runs under the default sandbox; the example includes `sandbox.read` and
`sandbox.write` grants for `/srv/data`. Preinstall the `npx` package or choose
`network: host` for that server.

### Multiple upstreams

```yaml
credentials:
  github:
    source: env
    name: GITHUB_MCP_TOKEN
  filesystem:
    source: file
    path: /run/secrets/filesystem-token

servers:
  github:
    enabled: true
    transport: http
    url: "https://mcp.example.com/mcp"
    auth:
      type: bearer
      token: "${credential:github}"
    timeout: 60s

  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      API_KEY: "${credential:filesystem}"
    timeout: 60s
```

Tools become `github__<tool>` and `filesystem__<tool>`. Resource URIs become
`outpost://github/...` and `outpost://filesystem/...`. Add authorization rules
for each agent; upstream capability names in `names` are the exposed
`server__name` and `outpost://...` forms.

### OAuth-protected remote server

```yaml
servers:
  linear:
    enabled: true
    transport: http
    url: "https://mcp.linear.example/mcp"
    auth:
      type: oauth
      scopes: ["read"]
```

Authorize it once on the machine that runs Outpost:

```sh
outpost auth login linear
outpost auth status linear
```

With no `client_id`, Outpost uses dynamic client registration if the server
supports it. Add `client_id` and a `client_secret` credential for a
pre-registered confidential client. Run `auth login` before `serve`, or expect
the upstream to start degraded until login is complete.
