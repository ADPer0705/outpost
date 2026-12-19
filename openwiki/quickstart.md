---
type: tutorial
title: Quickstart
description: Get Outpost running end-to-end — install, initialize keys and vault, add an upstream and client, make your first MCP call, handle an approval, and verify the signed audit log.
tags: [quickstart, tutorial, getting-started, mcp]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-10066bffec1f610f3650c047
    resource: repo://deploy/install.sh
  - id: openwiki-source-f2dfa02964b3dd2757436dbe
    resource: repo://internal/cli/doc.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-d5ab79206fb63871fee698fe
    resource: repo://internal/hitl/doc.go
  - id: openwiki-source-97e6b817dd8b91e2312a2551
    resource: repo://internal/ingress/doc.go
  - id: openwiki-source-5077c4f3702f08ce3e7ac36d
    resource: repo://internal/multiplexer/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Quickstart

Outpost is a zero-trust MCP security gateway: it fronts any number of local and remote MCP servers behind one hardened endpoint, verifies what tools can do before trusting them, brokers credentials safely, and records a tamper-evident audit trail. This tutorial takes you from zero to a working, policy-checked tool call in a few minutes. Linux is required (Bubblewrap/Landlock/seccomp sandboxing).

## 1. Install

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/deploy/install.sh | sh
# …or build from source (Go 1.26+):  make install
```

The installer verifies SHA-256 and installs `outpost` to `~/.local/bin`. See [Installation and releases](guides/installation.md).

## 2. Initialize and audit your setup

```bash
outpost init              # config, 0600 master key, empty encrypted vault, Ed25519 audit keypair
outpost doctor --strict   # host (bwrap/Landlock), permissions, vault/keys, detector, static security
```

The starter config ships **no upstreams** and a deny-by-default `dev-standard` policy profile, so nothing is reachable until you add it deliberately.

## 3. Add an upstream, a policy rule, and a client

```bash
outpost upstream add fs --rw-bind /tmp/workspace -- \
  npx -y @modelcontextprotocol/server-filesystem /tmp/workspace

outpost policy rule add dev-standard --upstream fs --tool 'read_*' --tool 'list_*' --action allow
outpost client add me --policy dev-standard   # prints the op_live_… bearer token ONCE — save it

printf '%s' "$TOKEN" | outpost secret set github_pat   # optional: vault secrets via secret://
```

> [!IMPORTANT]
> `outpost client add` prints the `op_live_…` bearer token **once**; Outpost stores only its SHA-256 hash. Save it immediately or mint a replacement with `outpost client rotate <id>`.

Details: [Add an upstream](guides/add-an-upstream.md) · [Clients and policies](guides/clients-and-policies.md) · [Secrets and credentials](guides/secrets-and-credentials.md).

## 4. Serve and call a tool

```bash
outpost serve            # second terminal — or `outpost ui` for the browser console
outpost status           # confirm daemon + upstream health
```

> [!TIP]
> Prefer a browser? Run `outpost ui` (works both live and offline) or `outpost serve --ui` to open the embedded loopback Web UI with the same workflows as the CLI. See [Web UI](guides/web-ui.md).

```bash
export TOKEN=op_live_...                  # from step 3
export MCP=http://127.0.0.1:30000/mcp

curl -sSi "$MCP" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'   # capture Mcp-Session-Id

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'               # merged, namespaced fs__read_file …

curl -sS "$MCP" -H "Authorization: Bearer $TOKEN" -H "Mcp-Session-Id: <sid>" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
       "params":{"name":"fs__read_file","arguments":{"path":"hello.txt"}}}'
```

Tools appear as `<upstream>__<tool>`. Connecting a real agent (OpenCode, Claude, custom client) is the same handshake — see [Connect an agent](guides/connect-an-agent.md).

## 5. Approvals and audit

Calls matching an `ask` rule (or escalated by session risk) pause for a human instead of executing:

```bash
outpost approval ls            # pending suspended calls
outpost approval allow <id>    # add --otp <6-digit> for destructive tiers when prompted
outpost audit tail --lines 20  # what was decided, and why
outpost audit verify           # offline Ed25519 hash-chain verification
```

## Where to go next

| I want to… | Go to |
|---|---|
| Run it as a service / reload safely | [Operations and reloads](guides/operations-and-reloads.md) |
| Use the browser UI | [Web UI](guides/web-ui.md) · [Web UI API](reference/web-ui-api.md) |
| Understand the security model | [Security model](concepts/security-model.md) |
| Deep-dive IAM, DLP/taint, sandboxing, OAuth, HITL/audit | [Identity and access](security/identity-and-access.md) · [DLP, taint, and session risk](security/dlp-taint-and-session-risk.md) · [Sandbox, network, and runtime limits](security/sandbox-network-and-runtime-limits.md) |
| Look up a key, flag, route, or error code | [Configuration](reference/configuration.md) · [CLI](reference/cli.md) · [HTTP API](reference/http-api.md) · [Control plane](reference/control-plane-api.md) · [Errors and limits](reference/errors-and-limits.md) |
| Something broke / incident | [Troubleshooting](guides/troubleshooting.md) · [Incident response](guides/incident-response.md) |
| Contribute code | [Development](guides/development.md) · [Package map](reference/package-map.md) |
