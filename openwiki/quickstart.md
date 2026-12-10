---
type: quickstart
title: Quickstart
description: End-to-end setup for Outpost v2.1.0 from GitHub Release installer or source build to initializing vault/signing keys, running strict preflight checks, issuing MCP requests, handling HITL approvals, and verifying signed audit chains, with a task-routing index.
tags:
  - quickstart
  - tutorial
  - setup
  - cli
  - security
  - mcp
  - opencode
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-f7662b0397f0d36d42e19796
    resource: repo://internal/hitl/gate.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
  - id: openwiki-source-f67ccd6238b9d912c309c7c5
    resource: repo://scripts/install.sh
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Quickstart

Get Outpost running in under five minutes—sandboxing MCP servers, isolating credentials, pinning tool schemas with TOFU, and signing tamper-evident audit trails.

## 1. Install binaries (`outpost` & optional `outpost-detector`)

### Option A: GitHub Release installer (recommended on Linux `x86_64`)

Installs SHA-256-verified `outpost` and `outpost-detector` into `~/.local/bin` (pass `--with-systemd` to also install `outpost.service`):

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh
```

### Option B: Build from source (Go 1.26+ / Rust 1.85+)

```bash
make build
make install   # installs ./outpost into ~/.local/bin
```

To enable Tier-2 ONNX semantic taint and prompt-injection detection from source or after release installation:

```bash
make build-detector
make install
outpost models pull --variant int8
```

See [Installation and Releases](guides/installation-and-releases.md) for `OUTPOST_VERSION`, `INSTALL_DIR`, and manual tarball verification.

## 2. Initialize configuration, vault, and audit signing keys

```bash
outpost init
outpost doctor
outpost preflight --strict
```

[`outpost init`](reference/cli.md) creates `~/.config/outpost/outpost.yaml`, a `0600` 256-bit `master.key`, an empty AES-256-GCM `secrets.enc`, and an Ed25519 signing keypair (`audit.key` / `audit.pub`), printing all four paths ([`init.go`](../internal/cli/init.go#L30-L150)). The starter config ships one sandboxed `on_demand` upstream (`example-fs` with `seccomp`, `landlock`, `trust: trusted`, `sensitivity: internal`), a deny-by-default `dev-standard` profile, and enabled TOFU, DLP, Taint, HITL, RateLimit, and AuditSign defaults ([`config.go`](../internal/config/config.go#L250-L350)).

## 3. Register a client token & optional secrets

```bash
# Optional: store credentials cleanly inside AES-GCM vault
printf 'ghp_your_token\n' | outpost secret set github_pat

# Provision an agent client (save the displayed op_live_... token)
TOKEN=$(outpost client add claude --json | jq -r .token)
```

Verify access rules offline before boot:

```bash
outpost policy check claude example-fs read_file
```

## 4. Start the firewall & send MCP calls

```bash
outpost serve
```

In a second terminal, initialize an MCP session and invoke a tool:

```bash
INIT_HDRS=$(curl -sSi http://127.0.0.1:30000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
SESSION_ID=$(printf '%s' "$INIT_HDRS" | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}' | tr -d '\r')

curl -sS http://127.0.0.1:30000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Mcp-Session-Id: $SESSION_ID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
```

Every `POST /mcp` request carries `Authorization: Bearer <token>`, tools are addressed as `<upstream>__<tool>`, and the first allowed `tools/call` launches `on_demand` upstreams automatically ([`http.go`](../internal/ingress/http.go#L1-L407), [`multiplexer.go`](../internal/multiplexer/multiplexer.go#L1-L400), [`supervisor.go`](../internal/supervisor/supervisor.go#L1-L400)).

## 5. Monitor, approve, and verify logs

```bash
outpost audit tail -f          # stream ALLOW, DENY, SUSPEND, and ERROR records
outpost tofu ls                # inspect pinned canonical hashes & rug-pull quarantines
outpost approvals ls           # review calls paused on "ask" policy or Lethal Trifecta
outpost audit verify           # cryptographically validate Ed25519 hash-chain integrity
```

A suspended `tools/call` emits a `SUSPEND` event before blocking on HITL, followed by its terminal `ALLOW`, `DENY`, or `ERROR` record ([`hitl/gate.go`](../internal/hitl/gate.go), [`multiplexer.go`](../internal/multiplexer/multiplexer.go#L1-L400)).

## Task-routing index

| Task | Guide / Component |
| --- | --- |
| Install release binaries, systemd service, or build from source | [Installation and Releases](guides/installation-and-releases.md) |
| Connect OpenCode to Outpost (`opencode.json`, approvals, TOFU, session resets) | [Using Outpost with OpenCode](guides/opencode-tutorial.md) |
| Overall daemon architecture & request lifecycle | [Overview](architecture/overview.md), [Request lifecycle](architecture/request-lifecycle.md), [Runtime model](architecture/runtime-model.md) |
| Threat model, trust boundaries & cryptographic guarantees | [Security Model & Threat Architecture](architecture/security-model.md) |
| HTTP ingress, Host/Origin checks & sessions | [HTTP ingress](components/ingress.md), [HTTP API reference](reference/http-api.md) |
| Policy rules, `max_tier` & pipeline order | [Authorization and policy](components/authorization.md) |
| Unicode sanitization, schema compiler & TOFU | [Discovery sanitization, risk compiler and TOFU](components/discovery-and-tofu.md) |
| Rate limits, loop breaking, arg checks & DLP | [Argument inspection, rate limits and DLP](components/inspection-and-dlp.md) |
| Cross-turn taint, session FSM & ONNX worker | [Taint tracking, risk FSM and ONNX detector](components/taint-and-session-risk.md) |
| Yield-and-resume approvals & TOTP | [HITL approvals and TOTP](components/hitl-approvals.md) |
| Bubblewrap, seccomp, Landlock & egress proxy | [Kernel sandbox and egress proxy](components/sandbox-and-egress.md) |
| Vault encryption, OAuth 2.1 broker & dialer | [Secrets vault](components/secrets-vault.md), [Upstream transports and OAuth broker](components/transport.md) |
| Control socket, audit logs & OTLP traces | [Control plane](components/control-plane.md), [Audit and telemetry](components/audit-and-telemetry.md), [Supervisor](components/supervisor.md) |
| Config schema, operations, CLI, errors & glossary | [Configuration reference](guides/configuration.md), [Operations](guides/operations.md), [CLI reference](reference/cli.md), [Error codes](reference/errors.md), [Glossary](reference/glossary.md) |
