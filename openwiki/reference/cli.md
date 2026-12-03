---
type: reference
title: CLI reference
description: Complete Cobra command tree for outpost, covering global flags, security/TOFU/HITL/model commands, offline fallbacks, exit behavior, and JSON output contracts.
tags:
  - cli
  - reference
  - commands
  - flags
  - json-output
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-af9b71c9cf0a0ea48bb9bd95
    resource: repo://cmd/outpost/main.go
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-ac119c0855d1d563e7d08e04
    resource: repo://internal/cli/models.go
  - id: openwiki-source-3b25d5e2242cba34aedba12a
    resource: repo://internal/cli/policy.go
  - id: openwiki-source-4cf5a97c5e673f74f920edb3
    resource: repo://internal/cli/preflight.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-ab272a1491562d4040ec6a11
    resource: repo://internal/cli/sandbox.go
  - id: openwiki-source-e30e1a4fc9fd25024e88be04
    resource: repo://internal/cli/secret.go
  - id: openwiki-source-f44b58c0627cf352e3d8261a
    resource: repo://internal/cli/session.go
  - id: openwiki-source-821021de1d694925fbe87ac3
    resource: repo://internal/cli/tofu.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# CLI reference

`outpost` is a single Cobra CLI binary with no plugin system. All security, control-plane, audit verification, and in-sandbox shim commands live under the root command in [`internal/cli/root.go`](../../internal/cli/root.go#L79-L130).

## Global flags

Accepted on every command ([`root.go`](../../internal/cli/root.go#L94-L98)):

| Flag | Short | Default | Meaning |
| --- | --- | --- | --- |
| `--config` | `-c` | `os.UserConfigDir()/outpost/outpost.yaml` | configuration file (expanded via `config.ExpandPath`) |
| `--socket` | `-s` | `$XDG_RUNTIME_DIR/outpost/admin.sock`, else `os.TempDir()/outpost-<uid>.sock` | control socket |
| `--json` | — | `false` | pretty-printed machine-readable JSON on stdout (`SetEscapeHTML(false)`) |
| `--version` | `-v` | — | print version string and exit |
| `--help` | `-h` | — | command help |

## Command tree

[`NewRootCmd`](../../internal/cli/root.go#L79-L130) registers 20 explicit subcommands (19 user commands plus hidden `__sandbox-exec`) alongside Cobra's `completion` and `help`:

```
outpost
├── approvals [ls]
├── approve <approval-id>      [--otp <code>]
├── audit
│   ├── tail                   [--lines N] [--follow]
│   └── verify                 [--file PATH] [--pub PATH]
├── client add|ls|rm
├── completion                 bash|zsh|fish|powershell
├── deny <approval-id>         [--reason TEXT]
├── doctor
├── help                       [command]
├── init                       [--force]
├── models
│   ├── ls
│   └── pull [model-id]        [--variant fp32|int8]
├── policy check <client> <upstream> <tool>
├── preflight                  [--strict] [--mcp-json PATH]
├── reload
├── secret set|ls|rm
├── serve
├── session
│   ├── ls
│   └── reset <session-id>
├── status
├── tofu
│   ├── ls
│   ├── reset [upstream]       [--yes]
│   ├── revoke <upstream__tool>
│   └── trust <upstream__tool>
├── totp init                  [--account NAME] [--force]
├── upstream ls|start|stop|restart
├── version
└── __sandbox-exec             (hidden Linux in-sandbox shim)
```

## Daemon dependency & offline fallback

- **Control-socket required:** `status`, `upstream`, `reload`, `audit tail`, `approvals`/`approvals ls`, `approve`, `deny`, `session ls`, `session reset`.
- **Live-first with offline store fallback:** `tofu ls|trust|revoke|reset` ([`cli/tofu.go`](../../internal/cli/tofu.go#L80-L269)) try `control.Client` on `admin.sock` first and fall back to opening `tofu.json` directly using the encrypted vault's HKDF HMAC key when the daemon is offline (unless `--socket`/`-s` was explicitly specified).
- **Local / offline only:** `init`, `doctor`, `preflight`, `audit verify`, `client`, `secret`, `policy check`, `totp init`, `models ls|pull`, `version`, `completion`, `help`, and hidden `__sandbox-exec`.

## Core setup & diagnostic commands

- **`outpost init [--force]`** ([`cli/init.go`](../../internal/cli/init.go#L30-L150)): Creates `outpost.yaml`, `0600` `master.key`, empty `secrets.enc`, and `audit.key`/`audit.pub` Ed25519 keys. JSON keys: `status`, `config`, `master_key`, `vault`, `audit_pub`.
- **`outpost doctor`** ([`cli/doctor.go`](../../internal/cli/doctor.go#L48-L100)): Checks `bwrap_binary`, `bwrap_sandbox`, `landlock_abi`, `config_file`, `config_dir`, `config_perms`, `master_key`, `secret_vault`, `audit_key`, `audit_pub`, `detector_binary`, `detector_model`, and `detector_embed_model`, printing JSON `{healthy, checks}` and returning non-zero when unhealthy.
- **`outpost preflight [--strict] [--mcp-json PATH]`** ([`cli/preflight.go`](../../internal/cli/preflight.go#L1-L75)): Runs static security checks across `outpost.yaml` (and optional external `mcp.json`). JSON: `{critical, count, findings}`. With `--strict`, exits 1 if any `CRITICAL` finding exists.

## Policy & runtime administration

- **`outpost policy check <client> <upstream> <tool>`** ([`cli/policy.go`](../../internal/cli/policy.go#L1-L89)): Reads config from disk and calls `interceptor.EvaluatePolicy`, printing `ALLOW`, `ASK`, or `DENY` with `profile`, `matched_rule`, and `reason` (note: offline checks omit runtime compiler `BlastRadius`).
- **`outpost client add|ls|rm`**, **`outpost secret set|ls|rm`**, **`outpost upstream ls|start|stop|restart`**, **`outpost status`**, **`outpost reload`**, **`outpost serve`**, **`outpost version`**.

## Security & audit commands

- **TOFU manifest quarantine (`cli/tofu.go`):** `tofu ls`, `tofu trust <upstream__tool>`, `tofu revoke <upstream__tool>`, and `tofu reset [upstream] [--yes]`.
- **HITL approvals & TOTP ([`cli/approvals.go`](../../internal/cli/approvals.go#L19-L208)):**
  - `approvals` / `approvals ls` lists suspended requests (`approval_id`, client, tool, `tier`, `[OTP REQUIRED]`, `redacted_args`).
  - `approve <approval-id> [--otp <code>]` and `deny <approval-id> [--reason TEXT]` resolve suspended requests.
  - `totp init [--account NAME] [--force]` generates a 160-bit Base32 secret stored under `__outpost_totp_secret` and prints an `otpauth://` provisioning URI.
- **Session risk & IFC ([`cli/session.go`](../../internal/cli/session.go#L1-L90)):** `session ls` inspects monotonic risk scores and `max_sensitivity_read`; `session reset <session-id>` clears FSM risk and taint state.
- **ONNX detector weights ([`cli/models.go`](../../internal/cli/models.go#L1-L153)):** `models ls` reports cached model installation status; `models pull [model-id] [--variant fp32|int8]` downloads and SHA-256 verifies artifacts.
- **Audit streaming & verification ([`cli/audit.go`](../../internal/cli/audit.go#L1-L160)):**
  - `audit tail [--lines/-n N] [--follow/-f]` defaults `N` to `20` and exits cleanly on `SIGINT`/`SIGTERM`.
  - `audit verify [--file PATH] [--pub PATH]` validates the full hash chain and Ed25519 signatures from line 1 (`{valid, verified_events, file}` in JSON).
- **Hidden sandbox entrypoint ([`cli/sandbox.go`](../../internal/cli/sandbox.go#L1-L42)):** `__sandbox-exec` executes inside Bubblewrap (`/.outpost-exec`) to enforce rlimits, Landlock, and the local HTTP proxy bridge before execing the MCP server.

## Exit behavior

Command errors exit with `cli.ExitError.Code` when returned (defaulting to exit code `1` for general errors) after printing `error: <message>` to stderr (or `{"error":"<message>"}` to stdout with `--json`) in [`cmd/outpost/main.go`](../../cmd/outpost/main.go#L1-L48). `SilenceUsage` and `SilenceErrors` suppress Cobra's usage banners.

## See also

- [Using Outpost with OpenCode](../guides/opencode-tutorial.md) — end-to-end OpenCode setup using these commands.
- [Control plane](../components/control-plane.md) — Unix socket endpoints backing daemon CLI commands.
- [Operations guide](../guides/operations.md) — workflows for TOFU, HITL, secrets, and audit verification.
- [Error codes](errors.md) — JSON-RPC and HTTP error lookup table.
