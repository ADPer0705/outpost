---
type: guide
title: Operations guide
description: Operational runbooks for provisioning, pre-boot preflight checks, systemd hosting, TOTP/HITL approvals, TOFU quarantine remediation, secret rotation, hot reloads, ONNX models, and signed audit verification.
tags:
  - operations
  - systemd
  - security
  - totp
  - tofu
  - reload
  - audit-verify
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-8d0ba39c37b2b73f1236a919
    resource: repo://deploy/systemd/outpost.service
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-64a58bb7e2162e625cfc122b
    resource: repo://internal/cli/doctor.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-ac119c0855d1d563e7d08e04
    resource: repo://internal/cli/models.go
  - id: openwiki-source-37a23f67bbfef69e23365709
    resource: repo://internal/cli/status.go
  - id: openwiki-source-821021de1d694925fbe87ac3
    resource: repo://internal/cli/tofu.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Operations guide

This runbook covers day-to-day administration of Outpost across initialization, host diagnostics, daemon supervision, runtime approvals, and tamper-evident audit verification.

## 1. Initialization, host checks, and preflight checks

- **Provision credentials & keys ([`cli/init.go`](../../internal/cli/init.go#L30-L150)):** `outpost init` refuses to overwrite an existing `outpost.yaml` unless `--force` is passed. It generates a `0600` 256-bit `master.key`, empty AES-256-GCM `secrets.enc`, default configuration, and Ed25519 audit signing keypair (`audit.key` / `audit.pub`), printing every generated file path.
- **Host readiness (`outpost doctor`, [`cli/doctor.go`](../../internal/cli/doctor.go#L48-L100)):** Verifies `bwrap_binary`, `bwrap_sandbox` (`--unshare-pid` probe), `landlock_abi`, `config_file`, `config_dir`, `config_perms`, `master_key`, `secret_vault`, `audit_key`, `audit_pub`, and detector binary/model readiness (`detector_binary`, `detector_model`, `detector_embed_model`), exiting non-zero when unhealthy.
- **Static config & `mcp.json` preflight ([`cli/preflight.go`](../../internal/cli/preflight.go#L1-L75)):** Before starting `outpost serve`, run `outpost preflight --strict` (optionally `--mcp-json ~/.config/claude/mcp.json`) to block startup on plaintext credentials, unsandboxed stdio upstreams, shell+unrestricted-network combos, or broad `rw_binds`.

## 2. Systemd hosting and hot reloads

Install both Go/Rust binaries and the systemd user unit either via `curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh -s -- --with-systemd` ([`scripts/install.sh#L101-L110`](../../scripts/install.sh#L101-L110)) or from source via `make service-install`, which deploys [`deploy/systemd/outpost.service`](../../deploy/systemd/outpost.service#L1-L14) (`ExecStart=%h/.local/bin/outpost serve`, `ExecReload=/bin/kill -HUP $MAINPID`, `Restart=on-failure`, and `NoNewPrivileges=no` so Bubblewrap user namespaces remain usable inside the service).

At startup, the daemon emits `Outpost <version> listening on http://<addr> (control: <socket>)` and on shutdown emits `Shutting down Outpost...` ([`daemon.go`](../../internal/daemon/daemon.go#L380-L392)).

[`outpost reload`](../../internal/daemon/daemon.go#L605-L654) (`POST /v1/reload` or `SIGHUP`):
- Immediately reloads client bearer tokens (`auth.clients`), policy profiles/rules ([`policy.go`](../../internal/interceptor/policy.go#L1-L178)), vault secrets, DLP Aho-Corasick patterns (`ReloadFromVault`), and `hitl.Gate` / `broker.Manager` vault references.
- [`supervisor.Reload`](../../internal/supervisor/supervisor.go) immediately stops deleted upstreams and updates stored configs for existing ones, while running upstreams keep their active process/transport (`command`, `args`, `env`, `sandbox`) until `outpost upstream restart <name>`.
- Changes to `server.listen`, `observability.audit_log`, or the daemon socket path require a full daemon restart.

## 3. Secrets & OAuth rotation

Store secrets with `outpost secret set <name>` (stdin or positional argument) and reference them either standalone (`secret://github_pat`) or inline (`Bearer secret://remote_docs_token`) across upstream `env`, `headers`, `oauth.client_secret`, and `oauth.subject_token`. After updating or deleting secrets, trigger `outpost reload` to recompile DLP patterns and pick up updated vault values on subsequent upstream restarts or token refreshes.

## 4. TOTP provisioning & HITL approval workflow

1. Provision the second factor once: `outpost totp init` writes a 160-bit Base32 secret into the encrypted vault under `__outpost_totp_secret` and prints an `otpauth://` provisioning URI for any authenticator app ([`cli/approvals.go`](../../internal/cli/approvals.go#L156-L208)).
2. When an `"ask"` policy rule, Lethal Trifecta check, or elevated session FSM suspends a tool call, inspect pending entries (`outpost approvals ls`) and resolve within `security.hitl.timeout` (`120s` default):
   - Approve (`outpost approve <id>` or `--otp <code>` for `TIER_3_DESTRUCTIVE` when `require_totp_for_destructive: true`) or reject (`outpost deny <id> --reason "..."`).

## 5. TOFU quarantine & session risk remediation

- **Rug-pull quarantine ([`cli/tofu.go`](../../internal/cli/tofu.go#L80-L269)):** Run `outpost tofu ls` to review pinned hashes and `quarantine_reason`. Re-trust verified upgrades with `outpost tofu trust <upstream>__<tool>`, manually quarantine suspicious tools with `outpost tofu revoke <upstream>__<tool>`, or clear upstream pins via `outpost tofu reset [upstream]` (with `--yes` if omitting `[upstream]`; all try `/v1/tofu/*` on the running daemon first and fall back offline when stopped).
- **Session risk resets ([`cli/session.go`](../../internal/cli/session.go#L1-L90)):** Inspect monotonic risk scores and IFC flags via `outpost session ls`, and clear quarantined or elevated sessions (along with their taint buffers) via `outpost session reset <session-id>`.

## 6. ONNX detector model installation

Inspect pinned revisions (`prompt-injection-guard-small`, `prompt-injection-guard-base`, `fp32`/`int8`) via `outpost models ls` and download SHA-256/size-verified weights via `outpost models pull [model-id] --variant int8` ([`cli/models.go`](../../internal/cli/models.go#L1-L153)).

## 7. Audit tailing and Ed25519 log verification

- Watch live calls across allow/deny/suspend/error/egress outcomes with `outpost audit tail -n 50 -f`.
- Verify log integrity end-to-end against `audit.pub` via [`outpost audit verify`](../../internal/cli/audit.go#L1-L160) (supports `--file` and `--pub` overrides and `--json` verification output), ensuring unbroken sequence numbers, SHA-256 `prev_hash` links, and valid Ed25519 signatures from line 1.

## See also

- [Installation and Releases](installation-and-releases.md) — GitHub Release installer, tarballs, and upgrades.
- [Using Outpost with OpenCode](opencode-tutorial.md) — end-to-end OpenCode setup and daily workflow tutorial.
- [CLI reference](../reference/cli.md) — full command syntax, flags, and JSON schemas.
- [Troubleshooting](troubleshooting.md) — symptom-driven diagnosis for sandboxes, TOFU, and sockets.
