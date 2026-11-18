---
type: guide
title: Quickstart
description: Get Outpost from a source checkout to a working, policy-gated tools/call in seven steps, then find the page that covers whatever you need next.
tags: [quickstart, getting-started, tutorial, mcp, setup]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Quickstart

Outpost is a single Go binary that sits between MCP clients and MCP servers. It presents one
endpoint, namespaces every upstream tool as `upstream__tool`, enforces a per-client allow/deny
policy before a call leaves the process, optionally sandboxes stdio servers with Bubblewrap,
and writes an audit record for every tool call.

This page gets you to your first successful call. It assumes Linux and a shell. The wiki
documents the code in this tree; the repository `README.md` describes a broader design that is
not implemented here, so trust the source and these pages.

## 1. Prerequisites

| Need | Why | Check |
| --- | --- | --- |
| Go 1.26 or newer | build | `go version` |
| A POSIX shell, `curl` | run and test | `curl --version` |
| Bubblewrap | only for sandboxed stdio upstreams | `bwrap --version` |
| An MCP server to proxy | the thing being proxied | see step 4 |
| `npx` (optional) | the default sample upstream | `npx --version` |

Bubblewrap is not required to start; only upstreams with `sandbox.enabled: true` need it.

## 2. Build and install

```bash
git clone https://github.com/ADPer0705/outpost
cd outpost
make install
```

`make install` builds with version metadata and copies the binary to `~/.local/bin/outpost`.
If that directory is not on `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
outpost --version
```

## 3. Initialize

```bash
outpost init
```

```
Initialized Outpost:
  Config:     /home/you/.config/outpost/outpost.yaml
  Master Key: /home/you/.config/outpost/master.key (0600)
  Vault:      /home/you/.config/outpost/secrets.enc (0600)
```

This created an encrypted secret vault and a starter config with one upstream named
`example-fs`, a deny-by-default policy profile called `dev-standard`, and an audit file at
`~/.local/share/outpost/audit.jsonl`.

Check the host while you are here:

```bash
outpost doctor
```

Every line should be `[OK]`. A failing `bwrap_sandbox` only matters if you plan to sandbox.

## 4. Create a client

```bash
outpost client add me
```

```
Client "me" registered (profile: dev-standard)
Bearer Token (save now, shown once): op_live_9f31c0a4…
```

Copy the `op_live_…` value. It is stored only as a hash and cannot be shown again.

The default profile `dev-standard` allows `example-fs` tools matching `read_*` and `list_*`,
and denies everything else.

## 5. Make sure the sample upstream works

The starter config runs:

```yaml
command: npx
args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
sandbox:
  enabled: true
  network: true
```

That needs Node and network access on first run. Two options:

- **Keep it:** confirm `npx -y @modelcontextprotocol/server-filesystem /tmp` works, then
  continue.
- **Replace it:** point `command`/`args` at any stdio MCP server you already have. The
  protocol is the same. Edit `~/.config/outpost/outpost.yaml`.

A minimal replacement looks like:

```yaml
upstreams:
  myserver:
    transport: stdio
    command: /usr/local/bin/my-mcp-server
    args: []
    lifecycle:
      mode: on_demand

policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "myserver"
        tools: ["*"]
        action: "allow"
```

## 6. Run the proxy

```bash
outpost serve
```

```
Outpost 1.0.0 listening on http://127.0.0.1:8080 (control: /run/user/1000/outpost/admin.sock)
```

Leave it running. In another terminal:

```bash
outpost status
```

```
Outpost 1.0.0  (PID 48211, uptime 3s)
Ingress: http://127.0.0.1:8080
Socket:  /run/user/1000/outpost/admin.sock

  example-fs         stdio            state=STOPPED      tools=0 restarts=0
```

`STOPPED` is normal: the sample upstream is on-demand and starts on the first request.

## 7. Make your first call

```bash
export TOKEN=op_live_9f31c0a4…   # from step 4
export MCP=http://127.0.0.1:8080/mcp

# handshake
curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

# list tools (this starts the upstream; the first call can take a few seconds)
curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# call one
curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"example-fs__list_directory","arguments":{"path":"/tmp"}}}'
```

Expected shape for the list:

```json
{"jsonrpc":"2.0","id":2,"result":{"tools":[
  {"name":"example-fs__read_file","description":"Read a file","inputSchema":{…}},
  {"name":"example-fs__list_directory","description":"List a directory","inputSchema":{…}}
]}}
```

If `tools` is empty, the upstream failed to start (read on) or policy filtered everything
(see [Troubleshooting](guides/troubleshooting.md#empty-tool-list)).

## 8. Watch it being audited

```bash
outpost audit tail --lines 20
```

```
16:22:41.193  ALLOW  [me]  example-fs__list_directory            (412ms)
```

Every `tools/call` produces exactly one record with verdict `ALLOW`, `DENY` or `ERROR`.

## First-run checklist

| Check | Command | Expected |
| --- | --- | --- |
| binary installed | `outpost --version` | `1.0.0` or `1.0.0 (hash)` |
| host ready | `outpost doctor` | all `[OK]` |
| config parses | `outpost doctor` | `config_file` OK |
| daemon up | `outpost status` | uptime and upstream list |
| tools visible | `curl … tools/list` | array with `__` names |
| policy correct | `outpost policy check me example-fs read_file` | `ALLOW` |
| call works | `curl … tools/call` | `result` object |
| audit works | `outpost audit tail` | one line per call |

## Mental model

```
client ──POST /mcp──► ingress ──► multiplexer ──► policy ──► supervisor ──► transport ──► upstream
                          │            │             │           │             │
                          │            └─ audit every tools/call│             └─ stdio (bwrap) or HTTP
                          └─ bearer token → client ID ──────────┘
```

- The client never chooses an upstream directly; it spells `upstream__tool`.
- Policy is checked before the upstream is contacted.
- An on-demand upstream starts on first use and may be idle-reaped later.
- The control socket is separate from the MCP port and is used only by the CLI.

## Where to go next

| I want to… | Read |
| --- | --- |
| use it daily, run it under systemd, rotate credentials | [Operations guide](guides/operations.md) |
| understand every YAML key | [Configuration reference](guides/configuration.md) |
| get the big picture of the code | [Architecture overview](architecture/overview.md) |
| understand one request end to end | [Request lifecycle](architecture/request-lifecycle.md) |
| write policy rules that do what I mean | [Authorization and policy](components/authorization.md) |
| sandbox a stdio server correctly | [Upstream transports](components/transport.md) |
| store and reference credentials | [Secrets vault](components/secrets-vault.md) |
| see why a call failed | [Troubleshooting](guides/troubleshooting.md) |
| look up an error code | [Error codes](reference/errors.md) |
| call the HTTP API directly | [HTTP API reference](reference/http-api.md) |
| use or extend the CLI | [CLI reference](reference/cli.md) |
| build, test or add an interceptor | [Development guide](guides/development.md) |
| understand restarts and idle reaping | [Upstream supervisor](components/supervisor.md) |
| read the audit trail and export traces | [Audit and telemetry](components/audit-and-telemetry.md) |
| script against the daemon | [Control plane](components/control-plane.md) |

## Stop and clean up

`Ctrl-C` the foreground daemon. To remove everything you created:

```bash
rm -rf ~/.config/outpost ~/.local/share/outpost
```

That deletes the master key and vault; any secrets are gone.
