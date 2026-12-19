---
type: reference
title: CLI reference
description: Complete outpost command tree with global flags, JSON output contract, and config-mutation/reload behavior.
tags: [reference, cli, cobra]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-e333a12d47f3b860e7447115
    resource: repo://internal/cli/approval.go
  - id: openwiki-source-f2dfa02964b3dd2757436dbe
    resource: repo://internal/cli/doc.go
  - id: openwiki-source-64a58bb7e2162e625cfc122b
    resource: repo://internal/cli/doctor.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-821021de1d694925fbe87ac3
    resource: repo://internal/cli/tofu.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# CLI reference

Global persistent flags: `--config/-c <path>` (default `~/.config/outpost/outpost.yaml`), `--socket/-s <path>` (control socket; see [Configuration and state](../architecture/configuration-and-state.md) for resolution order), `--json` (machine-readable output), plus Cobra's `--version`/`--help`/`completion`.

**JSON contract:** with `--json`, commands emit 2-space-indented JSON (`SetEscapeHTML(false)`); empty lists render as `[]`, never `null`. Commands that print a structured report before failing (`doctor --json`, `audit verify --json`) emit exactly one JSON object and exit non-zero via a structured exit error. Errors otherwise render once at the root: `{"error": …}` on stdout under `--json`, `error: …` on stderr in human mode.

**Mutation contract:** config-changing commands (`upstream add|set|rm`, `client add|rm|rotate|set`, `policy add|set|rm|rule add|rm`, `config edit`) run under lock, refuse new CRITICAL preflight findings when `security.strict_audit_boot` is enabled, save atomically, and live-reload a reachable daemon unless `--no-reload` is passed (JSON reports `"reloaded": true|false`).

## Getting started

| Command | Purpose |
|---|---|
| `outpost init [--force]` | Create config, `0600` master key, empty vault, Ed25519 audit keypair. `--force` overwrites keys/vault and warns about breaking audit continuity. |
| `outpost doctor [--strict] [--mcp-json PATH] [--only host,config,detector,security]` | Host checks (`bwrap`, Landlock), config/permissions, vault/audit keys, detector model, and static security findings. `--strict` also fails on HIGH. |
| `outpost version` | Print build version/commit injected via ldflags. |

## Daemon

| Command | Purpose |
|---|---|
| `outpost serve [--ui] [--ui-listen ADDR]` | Run the MCP gateway, control socket, and optionally the embedded UI (loopback only). |
| `outpost ui [--listen ADDR] [--no-open]` | Run the standalone Web UI; prints a bootstrap URL. |
| `outpost status` | Live daemon/upstream health via the control socket. |
| `outpost reload` | Hot-reload config + vault (`SIGHUP` equivalent). |

## Upstreams & access

| Command | Purpose |
|---|---|
| `outpost upstream ls\|show <name>` | List/inspect configured upstreams. |
| `outpost upstream add <name> (--url URL \| -- <cmd> [args...])` | Register an upstream (sandbox defaults on for stdio; see [Add an upstream](../guides/add-an-upstream.md)). |
| `outpost upstream set <name> [-- <cmd> [args...]]` | Update fields; `--unset-env`/`--unset-header` remove keys. URL↔transport switches are rejected. |
| `outpost upstream rm <name>` | Remove. |
| `outpost upstream start\|stop\|restart <name>` | Live lifecycle actions over the control socket. |
| `outpost client add <id> [--policy P]` / `ls` / `rm` / `rotate` / `set` | Manage clients; `add`/`rotate` print the one-time `op_live_…` token. |
| `outpost policy ls\|show\|add\|set\|rm` | Manage policy profiles. |
| `outpost policy rule add <policy> …` / `rule rm <policy> <index>` | Append/remove ordered rules. |
| `outpost policy check <client> <upstream> <tool>` | Offline dry-run (static rules; no live `max_tier`). |
| `outpost secret set <name> [value]` / `ls` / `rm` | Vault CRUD; omit value to read masked stdin. Names/refs only listed — never values. |

## Runtime security

| Command | Purpose |
|---|---|
| `outpost approval ls` | Pending HITL approvals. |
| `outpost approval allow <id>` / `deny <id>` | Decide; destructive approvals may require a 6-digit `--otp` code (deny never does; `--reason` optional). |
| `outpost approval totp init` | Provision the vault TOTP seed (prints `otpauth://` provisioning). |
| `outpost session ls` / `session reset <id>` | Inspect/reset session risk + taint state. |
| `outpost tofu ls` | List pins (shows quarantined + pending). |
| `outpost tofu trust <upstream__tool>` | Promote the pending mutated definition to trusted. |
| `outpost tofu quarantine <upstream__tool>` | Force-quarantine a pin. |
| `outpost tofu reset [upstream]` | Clear pins for one upstream (or all). Live-first with offline fallback when the daemon is unreachable. |
| `outpost audit tail [-n N] [-f]` | Print/stream signed audit events. |
| `outpost audit verify` | Offline Ed25519 hash-chain verification (`--json` supported). |

## Configuration & models

| Command | Purpose |
|---|---|
| `outpost config path` | Print the resolved config path. |
| `outpost config show` | Print effective YAML. |
| `outpost config edit` | Validated edit (visudo-style): temp-file edit, strict-boot gate, atomic save + reload. |
| `outpost model ls` | Show pinned detector model (`potion-base-8M`) state and digests. |
| `outpost model pull` | Download + SHA-256/size-verify weights atomically. |

Hidden: `__sandbox-exec` is the internal Bubblewrap shim entrypoint (not a user command). Shell completions: `outpost completion <bash|zsh|fish|powershell>` (Cobra-generated).
