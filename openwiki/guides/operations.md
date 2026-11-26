---
type: guide
title: Operations guide
description: Operational runbooks for provisioning, pre-boot auditing, systemd hosting, TOTP/HITL approvals, TOFU quarantine remediation, secret rotation, hot reloads, ONNX models, and signed audit verification.
tags: [operations, systemd, security, totp, tofu, reload, audit-verify]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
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
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Operations guide

This runbook covers day-to-day administration of Outpost v2.0.0 across initialization, host diagnostics, daemon supervision, runtime approvals, and tamper-evident audit verification.

## 1. Initialization, host checks, and pre-boot audits

- **Provision credentials & keys ([`cli/init.go#L32-L91`](../../internal/cli/init.go#L32-L91)):** `outpost init` refuses to overwrite an existing `outpost.yaml` unless `--force` is passed. It generates a `0600` 256-bit `master.key`, empty AES-256-GCM `secrets.enc`, default configuration, and Ed25519 audit signing keypair (`audit.key` / `audit.pub`), printing every generated file path.
- **Host readiness (`outpost doctor`, [`cli/doctor.go#L27-L123`](../../internal/cli/doctor.go#L27-L123)):** Runs up to seven checks—`bwrap_binary`, `bwrap_sandbox` (`--unshare-pid` probe), `config_file`, `master_key` (`0600`), `secret_vault`, `landlock_abi`, and `audit_key` (`0600` when configured)—returning exit code 1 if any check fails.
- **Static config & `mcp.json` audit ([`cli/audit_config.go#L17-L59`](../../internal/cli/audit_config.go#L17-L59)):** Before starting `outpost serve`, run `outpost audit-config --strict` (optionally `--mcp-json ~/.config/claude/mcp.json`) to block startup on plaintext credentials, unsandboxed stdio upstreams, shell+unrestricted-network combos, or broad `rw_binds`.

## 2. Systemd hosting and hot reloads

Install both Go/Rust binaries and the systemd user unit via `make service-install`, which deploys [`deploy/systemd/outpost.service`](../../deploy/systemd/outpost.service#L1-L14) (`ExecStart=%h/.local/bin/outpost serve`, `ExecReload=/bin/kill -HUP $MAINPID`, `Restart=on-failure`, and `NoNewPrivileges=no` so Bubblewrap user namespaces remain usable inside the service).

[`outpost reload`](../../internal/daemon/daemon.go#L417-L448) (`POST /v1/reload` or `SIGHUP`):
- Immediately reloads client bearer tokens (`auth.clients`), policy profiles/rules ([`policy.go#L19-L43`](../../internal/interceptor/policy.go#L19-L43)), vault secrets, DLP Aho-Corasick patterns (`ReloadFromVault`), and `hitl.Gate` / `broker.Manager` vault references.
- [`supervisor.Reload`](../../internal/supervisor/supervisor.go#L279-L309) immediately stops deleted upstreams and updates stored configs for existing ones, but running upstreams keep their active process/transport (`command`, `args`, `env`, `sandbox`) until `outpost upstream restart <name>`.
- Changes to `server.listen`, `observability.audit_log`, or the daemon socket path require a full daemon restart.

## 3. Secrets & OAuth rotation

Store secrets with `outpost secret set <name>` (stdin or positional argument) and reference them either standalone (`secret://github_pat`) or inline (`Bearer secret://remote_docs_token`) across upstream `env`, `headers`, `oauth.client_secret`, and `oauth.subject_token`. After updating or deleting secrets, trigger `outpost reload` to recompile DLP patterns and pick up updated vault values on subsequent upstream restarts or token refreshes.

## 4. TOTP provisioning & HITL approval workflow

1. Provision the second factor once: `outpost totp init` writes a 160-bit Base32 secret into the encrypted vault under `__outpost_totp_secret` and prints an `otpauth://` provisioning URI for any authenticator app ([`cli/approvals.go#L99-L123`](../../internal/cli/approvals.go#L99-L123)).
2. When an `"ask"` policy rule, Lethal Trifecta check, or elevated session FSM suspends a tool call, inspect pending entries (`outpost approvals ls`) and resolve within `security.hitl.timeout` (`120s` default):
   - Approve (`outpost approve <id>` or `--otp <code>` for `TIER_3_DESTRUCTIVE` when `require_totp_for_destructive: true`) or reject (`outpost deny <id> --reason "..."`).

## 5. TOFU quarantine & session risk remediation

- **Rug-pull quarantine ([`cli/tofu.go#L43-L168`](../../internal/cli/tofu.go#L43-L168)):** Run `outpost tofu ls` to review pinned hashes and `quarantine_reason`. Re-trust verified upgrades with `outpost tofu trust <upstream>__<tool>`, manually quarantine suspicious tools with `outpost tofu revoke <upstream>__<tool>`, or clear upstream pins via `outpost tofu reset [upstream]` (all try `/v1/tofu/*` on the running daemon first and fall back offline when stopped).
- **Session risk resets ([`cli/session.go#L16-L55`](../../internal/cli/session.go#L16-L55)):** Inspect monotonic risk scores and IFC flags via `outpost session ls`, and clear quarantined or elevated sessions (along with their taint buffers) via `outpost session reset <session-id>`.

## 6. ONNX detector model installation

Inspect pinned revisions (`prompt-injection-guard-small`, `prompt-injection-guard-base`, `fp32`/`int8`) via `outpost models ls` and download SHA-256/size-verified weights via `outpost models pull [model-id] --variant int8` ([`cli/models.go#L16-L65`](../../internal/cli/models.go#L16-L65)).

## 7. Audit tailing and Ed25519 log verification

- Watch live calls across allow/deny/suspend/error/egress outcomes with `outpost audit tail -n 50 -f`.
- Verify log integrity end-to-end against `audit.pub` via [`outpost audit verify`](../../internal/cli/audit.go#L59-L97) (supports `--file` and `--pub` overrides and `--json` verification output), ensuring unbroken sequence numbers, SHA-256 `prev_hash` links, and valid Ed25519 signatures from line 1.

## See also

- [CLI reference](../reference/cli.md) — full command syntax, flags, and JSON schemas.
- [Troubleshooting](troubleshooting.md) — symptom-driven diagnosis for sandboxes, TOFU, and sockets.
