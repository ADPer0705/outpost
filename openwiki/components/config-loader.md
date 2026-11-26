---
type: component
title: Configuration loader
description: YAML configuration loading, atomic saving, path expansion, v2.0.0 security defaults, and pre-boot static security auditing via internal/staticaudit.
tags: [config, yaml, defaults, static-audit, schema]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
  - id: openwiki-source-cab966efbe61ea7ebf91f0e1
    resource: repo://internal/cli/audit_config.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-93e4da3879f99be90ca91b4a
    resource: repo://internal/staticaudit/auditor.go
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Configuration loader

`internal/config` defines Outpost's declarative YAML schema (`outpost.yaml`), path expansion rules, atomic persistence helpers, and secure-by-default initialization values. Before the daemon spawns any upstream process, `internal/staticaudit` inspects both `outpost.yaml` and optional Claude/Cursor/OpenCode `mcp.json` files for high-risk misconfigurations.

## Top-level schema

[`Config`](../../internal/config/config.go#L13-L21) now declares seven top-level YAML sections: the original six required sections (`server`, `secrets`, `auth`, `upstreams`, `policies`, `observability`) plus the optional v2 `security` section (`yaml:"security,omitempty"`).

### Server, upstreams, and sandboxes

- [`ServerConfig`](../../internal/config/config.go#L23-L30) adds HTTP ingress hardening fields alongside `listen` and `admin_socket`: `allowed_hosts`, `allowed_origins`, `max_body_bytes`, and `require_session_id`.
- [`UpstreamConfig`](../../internal/config/config.go#L47-L61) extends `stdio` and `streamable_http` settings with:
  - `trust` (`"trusted"`, `"semi_trusted"`, `"untrusted"`) and `sensitivity` (`"public"`, `"internal"`, `"confidential"`, `"secret"`) for cross-turn taint tracking and FSM risk transitions.
  - `allow_loopback` to explicitly permit loopback targets in `SafeDialer` for local testing.
  - `tls` ([`TLSConfig`](../../internal/config/config.go#L63-L67)): `client_cert`, `client_key`, and `ca_file` for upstream mTLS.
  - `oauth` ([`OAuthConfig`](../../internal/config/config.go#L69-L77)): `token_url`, `client_id`, secret-referenced `client_secret` / `subject_token`, RFC 8707 `resource`, `scopes`, and `grant_type` (`"client_credentials"` or `"token_exchange"`).
- [`SandboxConfig`](../../internal/config/config.go#L79-L89) adds `allowed_domains` (enforced by the local egress proxy), `memory_max_mb`, `max_open_files`, and `*bool` kernel toggles `seccomp` and `landlock`.

### Policies and security subsections

- [`PolicyRule`](../../internal/config/config.go#L103-L108) adds `"ask"` to `action` (`"allow" | "deny" | "ask"`) and an optional `max_tier` compiled `BlastRadius` ceiling.
- [`SecurityConfig`](../../internal/config/config.go#L115-L174) groups eight controls: `strict_audit_boot` (`bool`), `tofu`, `dlp`, `taint`, `detector`, `hitl`, `rate_limit`, and `audit_sign`.
- Optional boolean toggles across `SandboxConfig` and `SecurityConfig` use [`BoolVal`](../../internal/config/config.go#L177-L182) (`BoolPtr` at `#L185-L187`) so omitted YAML booleans fall back to subsystem defaults (for example, TOFU, DLP, Taint, RateLimit, AuditSign, Seccomp, and Landlock default enabled when omitted).

## Path expansion, loading, and atomic saving

- [`ExpandPath`](../../internal/config/config.go#L190-L200) expands leading `~/` against `os.UserHomeDir()` (without resolving `~otheruser`), then delegates to `os.ExpandEnv`. `config.Load` calls `ExpandPath` on the config path itself, while consumers (`daemon.New`, `staticaudit`, `tofu`, `audit`) expand individual embedded paths before opening files.
- [`Load`](../../internal/config/config.go#L203-L219) unmarshals YAML into `Config` and guarantees non-nil `Upstreams` and `Policies` maps.
- [`Save`](../../internal/config/config.go#L222-L236) creates parent directories with mode `0700`, marshals YAML to `<target>.tmp` with mode `0600`, and atomically renames it over `<target>`.

Note that `server.admin_socket` is only consulted by [`daemon.New`](../../internal/daemon/daemon.go#L136-L138) when its `socketPath` parameter is empty. Because [`cli.NewRootCmd`](../../internal/cli/root.go#L30-L35) always initializes `--socket` (`GlobalOpts.SocketPath`) to `$XDG_RUNTIME_DIR/outpost/admin.sock` or `/tmp/outpost-<uid>.sock`, `outpost serve` always passes a non-empty `socketPath` unless `--socket ""` is specified ([`root.go#L47`](../../internal/cli/root.go#L47)).

## DefaultConfig defaults

[`DefaultConfig(configDir, dataDir, socketPath)`](../../internal/config/config.go#L239-L331) seeds a ready-to-audit starting configuration:

- **Server & secrets:** `listen: 127.0.0.1:8080`, `admin_socket: <socketPath>`, `max_body_bytes: 4194304` (4 MiB), `master.key` and `secrets.enc` in `configDir`.
- **Example upstream:** `example-fs` (`stdio`, `npx -y @modelcontextprotocol/server-filesystem /tmp`, `trust: "trusted"`, `sensitivity: "internal"`, `on_demand` with `10m` idle timeout, `5` restarts per `1m`, `sandbox.enabled: true`, standard Linux `ro_binds`, `seccomp: true`, `landlock: true`).
- **Policy & audit:** `dev-standard` profile (`default: "deny"`, allowing `example-fs` `read_*` / `list_*`) and `<dataDir>/audit.jsonl`.
- **Security defaults:** TOFU enabled (`<dataDir>/tofu.json`), DLP enabled (`512 KiB` max response, `4.5` entropy threshold), Taint enabled (`0.80` suspend / `0.88` block / budget `5`), HITL `120s` timeout, RateLimit enabled (`20 req/s`, burst `40`, loop threshold `3` in `10s`, idempotency `60s`), and AuditSign enabled (`<configDir>/audit.key` and `audit.pub`).

## Pre-boot static security auditing

[`staticaudit.AuditConfig`](../../internal/staticaudit/auditor.go#L43-L135) inspects a loaded `Config` deterministically before any subprocess starts:

| Code | Severity | Condition | Source |
| --- | --- | --- | --- |
| `NON_LOOPBACK_INGRESS` | `HIGH` | Non-loopback `server.listen` with empty `allowed_hosts` | [auditor.go#L50-L59](../../internal/staticaudit/auditor.go#L50-L59) |
| `PLAINTEXT_SECRET` | `CRITICAL` | Secret-like env/header key, known token prefix (`ghp_`, `sk-`, `AKIA`, etc.), or high-entropy string (`len >= 20`, Shannon `> 4.2`) lacking `secret://` | [auditor.go#L190-L231](../../internal/staticaudit/auditor.go#L190-L231) |
| `UNSANDBOXED_STDIO` | `CRITICAL` | `stdio` upstream with `sandbox.enabled: false` | [auditor.go#L73-L81](../../internal/staticaudit/auditor.go#L73-L81) |
| `TOXIC_EXEC_NETWORK_COMBO` | `CRITICAL` | Shell/interpreter binary (`sh`, `bash`, `python`, `node`, etc.) or `-c`/`-e`/`--eval` with unsandboxed execution or unrestricted `network: true` (`allowed_domains` empty) | [auditor.go#L83-L92](../../internal/staticaudit/auditor.go#L83-L92) |
| `BROAD_RW_BIND` | `CRITICAL` | `rw_binds` containing `/`, `/etc`, `/usr`, `/var`, `$HOME`, `.ssh`, `.gnupg`, `.aws`, `.kube`, or `.config` | [auditor.go#L94-L103](../../internal/staticaudit/auditor.go#L94-L103) |
| `DEFAULT_ALLOW_POLICY` | `HIGH` | Policy profile with `default: allow` | [auditor.go#L113-L123](../../internal/staticaudit/auditor.go#L113-L123) |
| `UNSIGNED_AUDIT_LOG` | `WARN` | `security.audit_sign.enabled: false` | [auditor.go#L125-L132](../../internal/staticaudit/auditor.go#L125-L132) |

[`AuditMCPJSON`](../../internal/staticaudit/auditor.go#L139-L178) scans external `mcp.json` manifests for plaintext credentials and `UNPROXIED_MCP_STDIO` (`HIGH`). Both are exposed via [`outpost audit-config`](../../internal/cli/audit_config.go#L17-L59) (`--strict`, `--mcp-json`, `--json`), and [`daemon.New`](../../internal/daemon/daemon.go#L68-L79) refuses to boot whenever `security.strict_audit_boot: true` and `staticaudit.HasCritical(findings)` returns true.

## See also

- [Configuration guide](../guides/configuration.md) — annotated field reference and security recipes.
- [CLI reference](../reference/cli.md) — `outpost audit-config`, `outpost init`, and `--config`.
- [Secrets vault](secrets-vault.md) — `secret://` resolution and key lifecycle.
