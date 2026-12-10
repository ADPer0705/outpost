---
type: component
title: Config Loader and Preflight
description: YAML configuration loading with KnownFields and Validate, atomic Save/WithLock, path expansion, v2.1.0 security defaults, and pre-boot static security auditing via internal/preflight.
tags: [config, yaml, defaults, preflight, schema]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-4cf5a97c5e673f74f920edb3
    resource: repo://internal/cli/preflight.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-624bec8caa72beb0cfc3a9ff
    resource: repo://internal/cli/serve.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-14f0172631fa42d3eccbf638
    resource: repo://internal/preflight/preflight.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Config Loader and Preflight

`internal/config` defines Outpost's declarative YAML schema (`outpost.yaml`), path expansion rules, strict structural validation, atomic persistence helpers, and secure-by-default initialization values. Before the daemon spawns any upstream process, `internal/preflight` inspects both `outpost.yaml` and optional Claude/Cursor/OpenCode `mcp.json` files for high-risk misconfigurations.

## Top-level schema

[`Config`](../../internal/config/config.go#L29-L37) declares seven top-level YAML sections: six core sections (`server`, `secrets`, `auth`, `upstreams`, `policies`, `observability`) plus the optional `security` section (`yaml:"security,omitempty"`).

### Server, upstreams, and sandboxes

- [`ServerConfig`](../../internal/config/config.go#L50-L57) pairs `listen` and `admin_socket` with HTTP ingress hardening fields: `allowed_hosts`, `allowed_origins`, `max_body_bytes`, and `require_session_id`.
- [`UpstreamConfig`](../../internal/config/config.go#L112-L126) extends `stdio` and `streamable_http` settings with:
  - `trust` (`"trusted"`, `"semi_trusted"`, `"untrusted"`) and `sensitivity` (`"public"`, `"internal"`, `"confidential"`, `"secret"`) for cross-turn taint tracking and FSM risk transitions.
  - `allow_loopback` to explicitly permit loopback targets in `SafeDialer` for local testing.
  - `tls` ([`TLSConfig`](../../internal/config/config.go#L133-L137)): `client_cert`, `client_key`, and `ca_file` for upstream mTLS.
  - `oauth` ([`OAuthConfig`](../../internal/config/config.go#L149-L157)): `token_url`, `client_id`, secret-referenced `client_secret` / `subject_token`, RFC 8707 `resource`, `scopes`, and `grant_type` (`"client_credentials"` or `"token_exchange"`).
- [`SandboxConfig`](../../internal/config/config.go#L173-L183) configures `enabled`, `ro_binds`, `rw_binds`, `network`, `allowed_domains` (enforced by the local egress proxy), `memory_max_mb`, `max_open_files`, and `*bool` kernel toggles `seccomp` and `landlock`.

### Policies and security subsections

- [`PolicyRule`](../../internal/config/config.go#L218-L223) supports `"allow"`, `"deny"`, and `"ask"` actions plus an optional `max_tier` compiled `BlastRadius` ceiling (`TIER_0_READ`..`TIER_3_DESTRUCTIVE`).
- [`SecurityConfig`](../../internal/config/config.go#L242-L251) groups eight controls: `strict_audit_boot` (`bool`), `tofu`, `dlp`, `taint`, `detector`, `hitl`, `rate_limit`, and `audit_sign`.
- Optional boolean toggles across `SandboxConfig` and `SecurityConfig` use [`BoolVal`](../../internal/config/config.go#L364-L369) so omitted YAML booleans fall back to subsystem defaults (TOFU, DLP, Taint, RateLimit, AuditSign, Seccomp, and Landlock default to enabled when omitted).

## Path expansion, loading, validation, and atomic saving

- [`ExpandPath`](../../internal/config/config.go#L378-L394) expands both bare `"~"` and leading `"~/"` against `os.UserHomeDir()` (without resolving `~otheruser`), then delegates to `os.ExpandEnv`. `config.Load` calls `ExpandPath` on the config path itself, while consumers (`daemon`, `preflight`, `tofu`, `audit`, `transport`, `sandbox`, `detector`, `inspector`) expand individual embedded paths before opening files.
- [`Load`](../../internal/config/config.go#L405-L431) decodes YAML using `yaml.NewDecoder` with `KnownFields(true)` (failing fast on unknown or misspelled keys), normalizes nil `Upstreams` and `Policies` maps, and runs [`Config.Validate`](../../internal/config/config.go#L436-L540) to enforce enum values, non-empty/no-`__` upstream names, `sha256:<64-hex>` client token hashes, valid `policy_profile` references, non-negative numeric bounds, `[0,1]` semantic thresholds, and positive duration strings.
- [`Save`](../../internal/config/config.go#L626-L664) creates parent directories with mode `0700`, marshals YAML, writes a `0600` temp file via `os.CreateTemp(dir, ".outpost-config-*.tmp")`, calls `Sync()` and `Close()`, and atomically renames it over the target. [`WithLock`](../../internal/config/config.go#L668-L692) serializes read-modify-write edits using an exclusive `syscall.Flock` on `<path>.lock`.

### Socket & config path resolution

- Default config path in [`internal/cli/root.go`](../../internal/cli/root.go#L41-L47) is `os.UserConfigDir()/outpost/outpost.yaml` (falling back to `"outpost.yaml"`).
- Default socket path in [`config.DefaultSocketPath`](../../internal/config/config.go#L612-L617) is `$XDG_RUNTIME_DIR/outpost/admin.sock` when `XDG_RUNTIME_DIR` is an absolute path, otherwise `os.TempDir()/outpost-<uid>/admin.sock`.
- `outpost serve` ([`serve.go`](../../internal/cli/serve.go#L24-L35)) passes `""` to `daemon.New` unless `--socket`/`-s` was explicitly set, so `server.admin_socket` in `outpost.yaml` takes precedence before falling back to `config.DefaultSocketPath()`. Client subcommands use [`resolveSocketPath`](../../internal/cli/root.go#L61-L77) with the same precedence.
- `outpost init` ([`init.go`](../../internal/cli/init.go#L41-L111)) refuses to overwrite an existing config without `--force`; passing `--force` overwrites `master.key`, `secrets.enc`, and `audit.{key,pub}`, invalidating prior secrets and audit continuity.

## DefaultConfig defaults

[`DefaultConfig(configDir, dataDir, socketPath)`](../../internal/config/config.go#L702-L795) seeds a ready-to-audit starting configuration:

- **Server & secrets:** `listen: 127.0.0.1:30000`, `admin_socket: <socketPath>`, `max_body_bytes: 4194304` (4 MiB), `master.key` and `secrets.enc` in `configDir`.
- **Example upstream:** `example-fs` (`stdio`, `npx -y @modelcontextprotocol/server-filesystem /tmp/outpost-workspace`, `trust: "trusted"`, `sensitivity: "internal"`, `on_demand` with `10m` idle timeout, `5` restarts per `1m`, `sandbox.enabled: true`, standard Linux `ro_binds`, `rw_binds: ["/tmp/outpost-workspace"]`, `network: true`, `allowed_domains: ["registry.npmjs.org"]`, `seccomp: true`, `landlock: true`).
- **Policy & audit:** `dev-standard` profile (`default: "deny"`, allowing `example-fs` `read_*` / `list_*`) and `<dataDir>/audit.jsonl`.
- **Security defaults:** TOFU enabled (`<dataDir>/tofu.json`), DLP enabled (`512 KiB` max response, `4.5` entropy threshold), Taint enabled (`0.80` suspend / `0.88` block / budget `5`), HITL `120s` timeout, RateLimit enabled (`20 req/s`, burst `40`, loop threshold `3` in `10s`, idempotency `60s`), and AuditSign enabled (`<configDir>/audit.key` and `audit.pub`).

## Pre-boot static security auditing

[`preflight.CheckConfig`](../../internal/preflight/preflight.go#L129-L224) inspects a loaded `Config` deterministically before any subprocess starts:

| Code | Severity | Condition | Source |
| --- | --- | --- | --- |
| `INVALID_UPSTREAM_NAME` | `CRITICAL` | Empty/whitespace upstream name or name containing `"__"` | [preflight.go#L150-L158](../../internal/preflight/preflight.go#L150-L158) |
| `NON_LOOPBACK_INGRESS` | `HIGH` | Non-loopback `server.listen` with empty `allowed_hosts` | [preflight.go#L136-L145](../../internal/preflight/preflight.go#L136-L145) |
| `PLAINTEXT_SECRET` | `CRITICAL` | Secret-like env/header key, known token prefix (`ghp_`, `sk-`, `AKIA`, `op_live_`, etc.), or high-entropy string lacking `secret://` | [preflight.go#L358-L435](../../internal/preflight/preflight.go#L358-L435) |
| `RESERVED_SECRET_REF` | `CRITICAL` | `secret://__outpost_*` reference targeting an internal reserved vault key | [preflight.go#L324-L335](../../internal/preflight/preflight.go#L324-L335) |
| `UNSANDBOXED_STDIO` | `CRITICAL` | `stdio` upstream with `sandbox.enabled: false` | [preflight.go#L168-L175](../../internal/preflight/preflight.go#L168-L175) |
| `TOXIC_EXEC_NETWORK_COMBO` | `CRITICAL` | Shell/interpreter binary (`sh`, `bash`, `python`, `node`, `npx`, `uvx`, etc.) or `-c`/`-e`/`--eval` without sandbox isolation or with unrestricted `network: true` (empty/wildcard `allowed_domains`) | [preflight.go#L177-L186](../../internal/preflight/preflight.go#L177-L186) |
| `BROAD_RW_BIND` | `CRITICAL` | `rw_binds` containing `/`, `/home`, `$HOME`, system dirs (`/etc`, `/usr`, `/var`, `/bin`, `/lib`, `/lib64`, `/sbin`, `/root`, `/proc`, `/sys`, `/dev`), sensitive home dotfiles (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.config`, `.local`), or configured Outpost protected files | [preflight.go#L188-L197](../../internal/preflight/preflight.go#L188-L197) |
| `DEFAULT_ALLOW_POLICY` | `HIGH` | Policy profile with `default: allow` | [preflight.go#L202-L212](../../internal/preflight/preflight.go#L202-L212) |
| `UNSIGNED_AUDIT_LOG` | `WARN` | `security.audit_sign.enabled: false` | [preflight.go#L214-L221](../../internal/preflight/preflight.go#L214-L221) |

[`CheckMCPJSON`](../../internal/preflight/preflight.go#L245-L300) scans external `mcp.json` manifests for plaintext credentials (in `env`, `headers`, `url` userinfo, and `url` query parameters), `RESERVED_SECRET_REF`, and `UNPROXIED_MCP_STDIO` (`HIGH`). Both are exposed via [`outpost preflight`](../../internal/cli/preflight.go#L18-L75) (`--strict`, `--mcp-json`, `--json`), and [`daemon.New`](../../internal/daemon/daemon.go#L101-L135) refuses to boot whenever `security.strict_audit_boot: true` and `preflight.HasCritical(findings)` returns true.

## See also

- [Configuration guide](../guides/configuration.md) — annotated field reference and security recipes.
- [CLI reference](../reference/cli.md) — `outpost preflight`, `outpost init`, and `--config`.
- [Secrets vault](secrets-vault.md) — `secret://` resolution and key lifecycle.
