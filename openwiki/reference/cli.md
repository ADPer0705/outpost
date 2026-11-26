---
type: reference
title: CLI reference
description: Complete Cobra command tree for outpost v2.0.0, covering global flags, v2 security/TOFU/HITL/model commands, offline fallbacks, exit behavior, and JSON schemas.
tags: [cli, reference, commands, flags, json-output]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-af9b71c9cf0a0ea48bb9bd95
    resource: repo://cmd/outpost/main.go
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-cab966efbe61ea7ebf91f0e1
    resource: repo://internal/cli/audit_config.go
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-ac119c0855d1d563e7d08e04
    resource: repo://internal/cli/models.go
  - id: openwiki-source-3b25d5e2242cba34aedba12a
    resource: repo://internal/cli/policy.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-0e89b7bdded66029680f4f54
    resource: repo://internal/cli/sandbox_shim.go
  - id: openwiki-source-e30e1a4fc9fd25024e88be04
    resource: repo://internal/cli/secret.go
  - id: openwiki-source-f44b58c0627cf352e3d8261a
    resource: repo://internal/cli/session.go
  - id: openwiki-source-821021de1d694925fbe87ac3
    resource: repo://internal/cli/tofu.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# CLI reference

`outpost` is a single Cobra CLI binary with no plugin system. All security, control-plane, audit verification, and in-sandbox shim commands live under the root command in [`internal/cli/root.go`](../../internal/cli/root.go#L37-L74).

## Global flags

Accepted on every command ([`root.go#L46-L48`](../../internal/cli/root.go#L46-L48)):

| Flag | Short | Default | Meaning |
| --- | --- | --- | --- |
| `--config` | `-c` | `os.UserConfigDir()/outpost/outpost.yaml` | configuration file (expanded via `config.ExpandPath`) |
| `--socket` | `-s` | `$XDG_RUNTIME_DIR/outpost/admin.sock`, else `os.TempDir()/outpost-<uid>.sock` | control socket |
| `--json` | — | `false` | pretty-printed machine-readable JSON on stdout (`SetEscapeHTML(false)`) |
| `--version` | `-v` | — | print version string and exit |
| `--help` | `-h` | — | command help |

## Command tree

[`NewRootCmd`](../../internal/cli/root.go#L50-L72) registers 20 commands plus Cobra's `completion` and `help`:

```
outpost
├── approvals ls
├── approve <approval-id>      [--otp <code>]
├── audit
│   ├── tail                   [--lines N] [--follow]
│   └── verify                 [--file PATH] [--pub PATH]
├── audit-config               [--strict] [--mcp-json PATH]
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
├── reload
├── secret set|ls|rm
├── serve
├── session
│   ├── ls
│   └── reset <session-id>
├── status
├── tofu
│   ├── ls
│   ├── reset [upstream]
│   ├── revoke <upstream__tool>
│   └── trust <upstream__tool>
├── totp init
├── upstream ls|start|stop|restart
├── version
└── __sandbox-exec             (hidden Linux in-sandbox shim)
```

## Daemon dependency & offline fallback

- **Control-socket required:** `status`, `upstream`, `reload`, `audit tail`, `approvals ls`, `approve`, `deny`, `session ls`, `session reset`.
- **Live-first with offline store fallback:** `tofu ls|trust|revoke|reset` ([`cli/tofu.go#L43-L168`](../../internal/cli/tofu.go#L43-L168)) try `control.Client` on `admin.sock` first and fall back to opening `tofu.json` directly using the encrypted vault's HKDF HMAC key when the daemon is offline.
- **Local / offline only:** `init`, `doctor`, `audit-config`, `audit verify`, `client`, `secret`, `policy check`, `totp init`, `models ls|pull`, `version`, `completion`, `help`, and hidden `__sandbox-exec`.

## Core setup & diagnostic commands

- **`outpost init [--force]`** ([`cli/init.go#L16-L97`](../../internal/cli/init.go#L16-L97)): Creates `outpost.yaml`, `0600` `master.key`, empty `secrets.enc`, and `audit.key`/`audit.pub` Ed25519 keys. JSON keys: `status`, `config`, `master_key`, `vault`, `audit_pub`.
- **`outpost doctor`** ([`cli/doctor.go#L23-L126`](../../internal/cli/doctor.go#L23-L126)): Checks `bwrap_binary`, `bwrap_sandbox`, `config_file`, `master_key`, `secret_vault`, `landlock_abi`, and `audit_key` (printing JSON `{healthy, checks}` before returning exit 1 on failures).
- **`outpost audit-config [--strict] [--mcp-json PATH]`** ([`cli/audit_config.go#L11-L60`](../../internal/cli/audit_config.go#L11-L60)): Runs static security checks across `outpost.yaml` (and optional external `mcp.json`). JSON: `{critical, count, findings}`. With `--strict`, exits 1 if any `CRITICAL` finding exists.

## Policy & runtime administration

- **`outpost policy check <client> <upstream> <tool>`** ([`cli/policy.go#L17-L42`](../../internal/cli/policy.go#L17-L42)): Reads config from disk and calls `interceptor.EvaluatePolicy`, printing `ALLOW`, `ASK`, or `DENY` with `profile`, `matched_rule`, and `reason` (note: offline checks omit runtime compiler `BlastRadius`).
- **`outpost client add|ls|rm`**, **`outpost secret set|ls|rm`**, **`outpost upstream ls|start|stop|restart`**, **`outpost status`**, **`outpost reload`**, **`outpost serve`**, **`outpost version`**.

## v2.0.0 security & audit commands

- **TOFU manifest quarantine (`cli/tofu.go`):** `tofu ls`, `tofu trust <upstream__tool>`, `tofu revoke <upstream__tool>`, and `tofu reset [upstream]`.
- **HITL approvals & TOTP ([`cli/approvals.go#L11-L127`](../../internal/cli/approvals.go#L11-L127)):**
  - `approvals ls` lists suspended requests (`approval_id`, client, tool, `tier`, `[OTP REQUIRED]`, `redacted_args`).
  - `approve <approval-id> [--otp <code>]` and `deny <approval-id> [--reason TEXT]` resolve suspended requests.
  - `totp init` generates a 160-bit Base32 secret stored under `__outpost_totp_secret` and prints an `otpauth://` provisioning URI.
- **Session risk & IFC ([`cli/session.go#L10-L59`](../../internal/cli/session.go#L10-L59)):** `session ls` inspects monotonic risk scores and `max_sensitivity_read`; `session reset <session-id>` clears FSM risk and taint state.
- **ONNX detector weights ([`cli/models.go#L10-L68`](../../internal/cli/models.go#L10-L68)):** `models ls` reports cached model installation status; `models pull [model-id] [--variant fp32|int8]` downloads and SHA-256 verifies artifacts.
- **Audit streaming & verification ([`cli/audit.go#L15-L101`](../../internal/cli/audit.go#L15-L101)):**
  - `audit tail [--lines/-n N] [--follow/-f]` defaults `N` to `20` and exits cleanly on `SIGINT`/`SIGTERM`.
  - `audit verify [--file PATH] [--pub PATH]` validates the full hash chain and Ed25519 signatures from line 1 (`{valid, verified_events, file}` in JSON).
- **Hidden sandbox entrypoint ([`cli/sandbox_shim.go#L11-L24`](../../internal/cli/sandbox_shim.go#L11-L24)):** `__sandbox-exec` executes inside Bubblewrap (`/.outpost-exec`) to enforce rlimits, Landlock, and the local HTTP proxy bridge before execing the MCP server.

## Exit behavior

Any `RunE` error exits `1` after printing `error: <message>` to stderr (or `{"error":"<message>"}` to stdout with `--json`). `SilenceUsage` and `SilenceErrors` suppress Cobra's usage banners.

## See also

- [Control plane](../components/control-plane.md) — Unix socket endpoints backing daemon CLI commands.
- [Operations guide](../guides/operations.md) — workflows for TOFU, HITL, secrets, and audit verification.
- [Error codes](errors.md) — JSON-RPC and HTTP error lookup table.
