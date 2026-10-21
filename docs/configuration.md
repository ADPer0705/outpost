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
    dir: ""
    restart: on-failure
    timeout: 60s

  remote:
    enabled: true
    transport: http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer ${REMOTE_TOKEN}"
    restart: on-failure
    timeout: 60s
```

| Field | Applies to | Notes |
| --- | --- | --- |
| `enabled` | all | Disabled servers are counted in health but not connected or exposed |
| `transport` | all | `stdio` or `http`; inferred from `command` or `url` when omitted |
| `command` | stdio | Executable to spawn |
| `args` | stdio | Argument array |
| `env` | stdio | Additional environment variables, overlaid on Outpost's environment |
| `dir` | stdio | Child working directory |
| `url` | http | Absolute `http://` or `https://` Streamable HTTP endpoint |
| `headers` | http | Headers added to every upstream HTTP request |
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

`env` values are overlaid on the process environment. Existing keys are
replaced; new keys are appended in sorted order. This is useful for upstream
credentials without changing the global environment.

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
  `headers`, `logging.file`, `logging.audit_file`,
  `security.prompt_injection.model_dir`, `security.ocr.command` and
  `security.ocr.languages`.
- The CLI saves the original, unexpanded document. It never writes expanded
  secrets back to disk.

If an expanded value is empty in a required field, validation fails at startup
(for example a stdio server with an empty `command`).

## File permissions and saving

Config saves are atomic (write a temporary file, then rename) and use mode
`0600`. The parent directory is created with mode `0700` if needed. Treat the
file as a secret store: it contains token hashes and may contain upstream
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

servers:
  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]

security:
  prompt_injection:
    model: prompt-injection-guard-small
    variant: fp32
    timeout: 15s
    probe_timeout: 5s
```

No agent token is needed in stdio mode. The client that launches Outpost is
trusted by the operating system, not authenticated by Outpost.

### Multiple upstreams

```yaml
servers:
  github:
    enabled: true
    transport: http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer ${GITHUB_MCP_TOKEN}"
    timeout: 60s

  filesystem:
    enabled: true
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    timeout: 60s
```

Tools become `github__<tool>` and `filesystem__<tool>`. Resource URIs become
`outpost://github/...` and `outpost://filesystem/...`.
