# Outpost

**Current version: `1.0.0`**

Outpost is an MCP proxy for home labs. It presents the tools of many upstream MCP servers
behind one endpoint, enforces a per-client allow/deny policy before a call leaves the process,
optionally runs stdio servers under a Linux Bubblewrap sandbox, keeps upstream credentials in
an AES-256-GCM vault, and records every tool call to an audit trail.

It is a single Go binary with no database and no external services. Agents connect over
Streamable HTTP with a bearer token; upstreams are reached over stdio or Streamable HTTP.

## What it does

- Proxies MCP **tools** from any number of upstream servers behind one endpoint.
- Namespaces every tool as `server__tool`, so an agent sees one flat, collision-free list.
- Enforces a **deny-by-default** policy per client. Denied tools are absent from
  `tools/list`; denied calls return a JSON-RPC error.
- Starts upstreams eagerly or on demand, watches stdio processes, retries crashes with
  exponential backoff and trips a circuit breaker after repeated failures.
- Stops idle on-demand upstreams and restarts them on the next request.
- Sandboxes stdio upstreams with Bubblewrap: private PID/IPC/UTS namespaces, an empty
  environment, dropped capabilities, optional network isolation and explicit bind mounts.
- Stores credentials encrypted at rest and injects them at launch using `secret://` references.
- Writes a JSONL audit event for every tool call and can export them as OTLP/HTTP traces.
- Exposes a Unix-socket control plane for status, restart, reload and live audit tailing.

### Scope of this release

| Implemented | Not implemented |
| --- | --- |
| `initialize`, `ping`, `tools/list`, `tools/call` | prompts, resources, resource templates, completions |
| stdio upstreams | stdio ingress |
| Streamable HTTP upstreams | legacy HTTP+SSE, WebSockets |
| bearer tokens, hashed at rest | OAuth, dynamic client registration |
| per-client tool policy | per-argument policy, rate limiting, approvals |
| Bubblewrap sandbox, AES-GCM vault, audit trail | prompt-injection scanning, content filters |
| Unix-socket control plane | Prometheus metrics, SSE event bus |

The gateway advertises only the `tools` capability and answers every other method with
JSON-RPC `-32601`. This is intentional, not a configuration gap.

## Requirements

| Need | Notes |
| --- | --- |
| Linux | the control plane uses Unix sockets; sandboxing uses namespaces |
| Go 1.26+ | only to build from source |
| Bubblewrap (`bwrap`) | only for upstreams with `sandbox.enabled: true` |
| `curl` | for the examples below |
| upstream MCP servers | anything speaking stdio or Streamable HTTP |

## Install

```bash
git clone https://github.com/ADPer0705/outpost
cd outpost
make install          # builds and installs to ~/.local/bin/outpost
```

Or build only:

```bash
make build            # writes ./outpost
make test             # go test -race -v ./...
make service-install  # installs a systemd user unit
```

## Quick start

```bash
outpost init
outpost doctor
outpost client add me        # prints a bearer token once — save it
outpost serve
```

`init` writes `~/.config/outpost/outpost.yaml`, a `0600` master key, an empty encrypted vault,
and a data directory for `audit.jsonl`. The starter config defines one sandboxed upstream,
`example-fs`, which runs the reference filesystem server through `npx` (Node and network
access are required on first run).

In another terminal:

```bash
outpost status

export TOKEN=op_live_...     # from client add
export MCP=http://127.0.0.1:8080/mcp

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"example-fs__list_directory","arguments":{"path":"/tmp"}}}'
```

Every tool call appears in the audit trail:

```bash
outpost audit tail --lines 20
# 16:22:41.193  ALLOW  [me]  example-fs__list_directory            (412ms)
```

The new client gets the `dev-standard` profile, which allows `example-fs` tools matching
`read_*` and `list_*` and denies everything else. Add rules before granting more.

## Architecture

```
        agents                                  upstream MCP servers
   ┌──────────────┐                          ┌──────────┐ ┌──────────┐
   │ Claude       │                          │ github   │ │ filesys  │
   │ Cursor       │                          └────▲─────┘ └────▲─────┘
   │ custom agent │                               │            │
   └──────┬───────┘                               │   stdio (bwrap) / Streamable HTTP
          │ POST /mcp + Bearer token              │
          ▼                                       │
   ┌─────────────────────────────────────────────────────────────────┐
   │                            O U T P O S T                        │
   │  ingress      multiplexer       interceptor      supervisor     │
   │  (net/http)   (names, IDs)      (policy)         (lifecycle)    │
   │  cipher       vault             audit            control        │
   └─────────────────────────────────────────────────────────────────┘
                                 │
              stdout · JSONL audit · OTLP traces · unix socket
```

- **Ingress** (`internal/ingress`) serves `GET /healthz`, rejects `GET /mcp` with 405, and
  handles `POST /mcp` after verifying a bearer token against SHA-256 hashes.
- **Multiplexer** (`internal/multiplexer`) implements MCP: handshake, `tools/list` fan-out,
  `tools/call` forwarding, name qualification, per-upstream request IDs and response
  correlation.
- **Interceptors** (`internal/interceptor`) run before and after a call. This release installs
  exactly one: the per-client policy check.
- **Supervisor** (`internal/supervisor`) owns one process or HTTP client per upstream, restart
  policy, backoff, circuit breaker and idle reaping.
- **Transports** (`internal/transport`) speak newline-delimited JSON over stdio (optionally
  under `bwrap`) or Streamable HTTP with session IDs and SSE.
- **Vault** (`internal/secrets`) is an AES-256-GCM encrypted string map resolved at launch.
- **Audit** (`internal/audit`) is an asynchronous JSONL writer with a 100-event ring, live
  subscribers and a best-effort OTLP exporter.
- **Control** (`internal/control`) is an HTTP API on a `0600` Unix socket, used only by the CLI.

A request flows: authenticate → parse JSON-RPC → validate the qualified tool name → policy →
acquire or start the upstream → MCP handshake (first use) → forward → restore the client's ID →
response interceptors → audit. Policy denial happens before any upstream contact.

## Configuration

Configuration is one YAML document. Paths accept a leading `~/` and environment variables.
Unknown keys are **silently ignored**, so verify changes with `outpost doctor` and
`outpost policy check`.

```yaml
server:
  listen: "127.0.0.1:8080"

secrets:
  master_key_path: "~/.config/outpost/master.key"
  vault_path: "~/.config/outpost/secrets.enc"

auth:
  clients:
    - id: "opencode-local"
      token_hash: "sha256:..."          # written by `outpost client add`
      policy_profile: "dev-standard"

upstreams:
  filesystem:
    transport: stdio                    # stdio | streamable_http
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: info
    sandbox:
      enabled: true
      ro_binds: [/usr, /lib, /lib64, /bin, /etc/ssl, /etc/resolv.conf,
                 /etc/nsswitch.conf, /etc/hosts]
      rw_binds: [/srv/data]
      network: true                     # needed for package downloads
    lifecycle:
      mode: on_demand                   # on_demand | eager
      idle_timeout: 10m
      max_restarts: 5
      restart_window: 1m

  remote-docs:
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer secret://remote_docs_token"

policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "filesystem"
        tools: ["read_*", "list_*"]
        action: "allow"
      - upstream: "remote-docs"
        tools: ["*"]
        action: "allow"

observability:
  audit_log: "~/.local/share/outpost/audit.jsonl"
  otel_endpoint: ""                     # e.g. http://127.0.0.1:4318
```

### Keys at a glance

| Section | Keys |
| --- | --- |
| `server` | `listen` |
| `secrets` | `master_key_path`, `vault_path` |
| `auth.clients[]` | `id`, `token_hash`, `policy_profile` |
| `upstreams.<name>` | `transport`, `command`, `args`, `url`, `headers`, `env`, `sandbox`, `lifecycle` |
| `sandbox` | `enabled`, `ro_binds`, `rw_binds`, `network` |
| `lifecycle` | `mode`, `idle_timeout`, `max_restarts`, `restart_window` |
| `policies.<profile>` | `default`, `rules[].upstream`, `rules[].tools`, `rules[].action` |
| `observability` | `audit_log`, `otel_endpoint` |

Notes that matter:

- The namespace separator is `__` and is not configurable. Upstream names must not contain
  `__`.
- Policy rules are evaluated in order and the first match wins. Put `deny` rules first when
  they overlap with a wildcard `allow`.
- `sandbox.enabled` defaults to `false` when omitted, which runs the child with full host
  access. `network` defaults to `false`, which adds `--unshare-net`.
- Secrets resolve only when the entire value is `secret://name`. `Bearer secret://name` is
  sent literally.
- Credential changes require restarting the affected upstream; `reload` does not restart
  running upstreams.

Full field reference: [openwiki/guides/configuration.md](openwiki/guides/configuration.md).

## CLI

Global flags: `--config/-c`, `--socket/-s`, `--json`.

| Command | Purpose |
| --- | --- |
| `outpost init [--force]` | create config, master key and vault |
| `outpost doctor` | check bwrap, namespaces, config, key permissions and vault |
| `outpost serve` | run the proxy and control plane |
| `outpost status` | daemon and upstream status via the socket |
| `outpost upstream ls\|start\|stop\|restart NAME` | manage running upstreams |
| `outpost client add\|ls\|rm` | register agents and mint bearer tokens |
| `outpost secret set\|ls\|rm` | manage the encrypted vault |
| `outpost policy check CLIENT UPSTREAM TOOL` | dry-run a policy decision |
| `outpost reload` | re-read config (same as `SIGHUP`) |
| `outpost audit tail [--lines N] [--follow]` | read or stream the audit trail |
| `outpost version` | print build version |

Commands that talk to a running daemon (`status`, `upstream`, `reload`, `audit`) need
`outpost serve`. Everything else works on files. Complete reference:
[openwiki/reference/cli.md](openwiki/reference/cli.md).

## Security model

- **Fail closed.** A client with no profile, an undefined profile, or no matching allow rule is
  denied. A new installation has zero clients.
- **Hashed tokens.** Only `sha256:<hex>` is stored; the token is shown once. Comparison uses
  `crypto/subtle`. Loss means `client rm` + `client add`.
- **Encrypted secrets.** AES-256-GCM over a JSON map, separate `0600` master key, atomic
  writes. There is no key rotation command.
- **Sandbox by default in the sample.** The generated config sandboxes `example-fs`. For your
  own upstreams, set `sandbox.enabled: true` explicitly.
- **Local-only ingress.** The default listener is `127.0.0.1:8080`. The control socket is
  `0600` inside a `0700` directory and has no additional authentication — anyone who can open
  it can restart upstreams.
- **Audit trailer.** One record per `tools/call` with client, tool, verdict, reason and
  duration. `tools/list` is not audited.

Known limitations worth planning around:

- Secrets passed to sandboxed stdio upstreams appear as `--setenv` arguments in
  `/proc/<pid>/cmdline`.
- HTTP upstream failures never trigger supervisor restarts or the circuit breaker.
- Upstream notifications are discarded; clients are told `listChanged: false`.
- `tools/list` silently omits upstreams that fail or take longer than 30 seconds.
- Request bodies over 4 MiB are truncated rather than rejected.
- There is no metrics endpoint and no debug log level; use the audit trail and
  `outpost status --json`.

## Operations

```bash
# foreground
outpost serve

# systemd user unit
make service-install
systemctl --user enable --now outpost.service
systemctl --user reload outpost.service     # SIGHUP reload
journalctl --user -u outpost.service -f
```

| Change | Reload | Restart upstream | Restart daemon |
| --- | --- | --- | --- |
| policy / clients | yes | no | no |
| add or remove upstream | yes | no | no |
| command, args, env, sandbox | no | yes | no |
| secret value | no | yes | no |
| `server.listen`, audit path, vault paths | no | no | yes |

Back up `outpost.yaml`, `master.key` and `secrets.enc` together. `init --force` regenerates the
key and destroys access to existing secrets.

Procedures and recovery: [openwiki/guides/operations.md](openwiki/guides/operations.md) and
[openwiki/guides/troubleshooting.md](openwiki/guides/troubleshooting.md).

## Development

```bash
make build     # ./outpost with version metadata
make test      # go test -race -v ./...
make vet
make fmt
```

Layout: `cmd/outpost` is the entry point; `internal/{core,config,secrets,version}` depend on
nothing else in the module; `internal/daemon` is the composition root and the only package
that wires everything. See [openwiki/guides/development.md](openwiki/guides/development.md).

Extension seams:

| Seam | Interface | Where |
| --- | --- | --- |
| policy / inspection | `interceptor.Interceptor` | add to the pipeline in `daemon.New` |
| new upstream kind | `transport.UpstreamTransport` | `transport.Build` switch |
| control operation | `control.Controller` | `control.NewServer` routes |
| CLI command | `*cobra.Command` | `cli.NewRootCmd` |

## Documentation

The `openwiki/` directory contains a source-grounded wiki with architecture, component,
operations and reference pages.

- [Quickstart](openwiki/quickstart.md)
- [Architecture overview](openwiki/architecture/overview.md)
- [Request lifecycle](openwiki/architecture/request-lifecycle.md)
- [Configuration reference](openwiki/guides/configuration.md)
- [Operations guide](openwiki/guides/operations.md)
- [Troubleshooting](openwiki/guides/troubleshooting.md)
- [HTTP API](openwiki/reference/http-api.md)
- [CLI reference](openwiki/reference/cli.md)
- [Error codes](openwiki/reference/errors.md)

## License

Apache License 2.0. See [LICENSE](LICENSE) for the full text.
