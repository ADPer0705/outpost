---
type: guide
title: Configuration Reference
description: Authoritative field-by-field YAML reference for outpost.yaml covering ingress hardening, encrypted vault paths, sandboxes, OAuth/mTLS, policies with max_tier, strict validation, and v2 security controls.
tags: [configuration, yaml, reference, security, sandbox, policy, guide]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-7cff84ad53db8835596078dc
    resource: repo://internal/config/outpost.example.yaml
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Configuration Reference

Outpost reads its entire declaration from `outpost.yaml` (`--config`, default `$XDG_CONFIG_HOME/outpost/outpost.yaml`). YAML parsing uses `KnownFields(true)` and [`Config.Validate`](../../internal/config/config.go#L405-L540), so unknown/misspelled keys, invalid enums, invalid durations, and broken `policy_profile` references are rejected at load time. The canonical example at [`internal/config/outpost.example.yaml`](../../internal/config/outpost.example.yaml#L1-L110) passes `outpost preflight --strict` with zero findings.

## Top-level structure

[`config.Config`](../../internal/config/config.go#L29-L37) consists of seven top-level YAML keys (`server`, `secrets`, `auth`, `upstreams`, `policies`, `observability`, and optional `security`).

## `server` (`ServerConfig`)

[`ServerConfig`](../../internal/config/config.go#L50-L57) configures the Streamable HTTP listener and Unix control socket:

| Field | Default (`DefaultConfig`) | Behavior |
| --- | --- | --- |
| `listen` | `"127.0.0.1:30000"` | TCP address for HTTP ingress; non-loopback without `allowed_hosts` triggers `HIGH` preflight finding |
| `admin_socket` | `$XDG_RUNTIME_DIR/outpost/admin.sock` | Control socket path (CLI `--socket` overrides this; falls back to `config.DefaultSocketPath()`) |
| `allowed_hosts` | `[]` | Extra permitted `Host` headers alongside loopback names (`localhost`, `127.0.0.1`, `::1`) |
| `allowed_origins` | `[]` | Permitted browser `Origin` headers (absent `Origin` passes; non-empty unlisted `Origin` fails HTTP `403`) |
| `max_body_bytes` | `4194304` (4 MiB) | Hard request body cap enforced with HTTP `413` (`http.MaxBytesReader`) |
| `require_session_id` | `false` | Rejects non-`initialize` calls lacking `Mcp-Session-Id` with HTTP `400` when `true` |

## `secrets` (`SecretsConfig`)

[`SecretsConfig`](../../internal/config/config.go#L66-L69): `master_key_path` (`0600` 32-byte hex key) and `vault_path` (AES-256-GCM encrypted `secrets.enc`).

## `auth` (`AuthConfig`)

[`AuthConfig`](../../internal/config/config.go#L76-L91) lists `clients[]` with `{id, token_hash, policy_profile}` managed via `outpost client add|ls|rm` (and `TokenHash` is omitted from JSON output).

## `upstreams.<name>` (`UpstreamConfig`)

The YAML map key `<name>` becomes the client-facing namespace prefix (`<name>__<tool>`). `Config.Validate` rejects empty upstream names or names containing `__` ([`config.go#L441-L448`](../../internal/config/config.go#L441-L448)).

| Field | Type / Default | Behavior |
| --- | --- | --- |
| `transport` | `"stdio"` \| `"streamable_http"` | Required transport driver |
| `command`, `args` | string, `[]string` | Stdio executable and arguments |
| `url`, `headers` | string, `map` | Remote endpoint and static headers (applied **after** default `Content-Type` and `Accept`, [`http.go#L196-L220`](../../internal/transport/http.go#L196-L220)); supports inline `secret://` |
| `env` | `map[string]string` | Stdio environment variables (passed via `cmd.Env`); supports `secret://` |
| `trust` | `"trusted"` \| `"semi_trusted"` \| `"untrusted"` | IFC integrity label; defaults to `untrusted` for `streamable_http`, `!sandbox.enabled`, or `sandbox.network: true` ([`multiplexer.go#L563-L574`](../../internal/multiplexer/multiplexer.go#L563-L574)) |
| `sensitivity` | `"public"` \| `"internal"` \| `"confidential"` \| `"secret"` | Minimum confidentiality tier tracked by session FSM and taint store (default `internal`) |
| `allow_loopback` | `false` | Permits loopback dials (`127.0.0.1`/`localhost`) in `SafeDialer` and `http://` OAuth token URLs |
| `tls` | `ca_file`, `client_cert`, `client_key` | Optional mTLS client certificates and custom trust roots |
| `oauth` | `OAuthConfig` | Client credentials or RFC 8693 token exchange (`grant_type`, `token_url`, `client_id`, `client_secret`, `subject_token`, `resource`, `scopes`) |
| `lifecycle` | `mode`, `idle_timeout`, `max_restarts`, `restart_window` | `eager` vs `on_demand` startup (`mode` != `"eager"` starts on demand; `max_restarts` defaults to `5` when `<= 0`; `restart_window` defaults to `1m`) |

### `sandbox` (`SandboxConfig`)

Omitted `sandbox.enabled` defaults to `false`, running `stdio` directly with the parent environment and zero isolation ([`config.go#L173-L183`](../../internal/config/config.go#L173-L183), [`stdio.go#L147-L200`](../../internal/transport/stdio.go#L147-L200)). When `enabled: true`:
- `ro_binds`: read-only binds (missing host paths skipped).
- `rw_binds`: writable directories (checked inside `ArgInspector` and `preflight`).
- `network` (default `false`) and `allowed_domains`: `--unshare-net` is passed whenever `!network || len(allowed_domains) > 0` ([`stdio.go#L330-L332`](../../internal/transport/stdio.go#L330-L332)); non-empty `allowed_domains` launches the `SandboxHook` UDS egress proxy.
- `seccomp` (`*bool`, default `true`) and `landlock` (`*bool`, default `true`): kernel enforcement toggles.
- `memory_max_mb` and `max_open_files`: applied via `RLIMIT_AS` / `RLIMIT_NOFILE` in `__sandbox-exec`.

## `policies.<profile>` (`PolicyProfile`)

- `default`: `"allow"`, `"ask"`, or `"deny"` (anything other than `"allow"`/`"ask"` defaults fail-closed to `"deny"`).
- `rules[]` ([`config.go#L218-L223`](../../internal/config/config.go#L218-L223), [`policy.go#L79-L178`](../../internal/interceptor/policy.go#L79-L178)): Evaluated first-match-wins with rune-based `*`/`?` globs (`"*"` fast path) on `upstream` and `tools[]`:
  - `action`: `"allow"`, `"ask"` (suspends for HITL approval), or `"deny"`.
  - `max_tier`: optional cap (`TIER_0_READ` … `TIER_3_DESTRUCTIVE`); invalid strings fail closed and tools whose compiler-assigned `BlastRadius` exceeds `max_tier` are denied.

## `observability` (`ObservabilityConfig`)

Accepts `audit_log` (JSONL path; empty disables file output) and `otel_endpoint` (OTLP/HTTP trace collector URL; empty disables trace export) ([`config.go#L231-L234`](../../internal/config/config.go#L231-L234), [`audit.go#L108-L134`](../../internal/audit/audit.go#L108-L134)).

## `security` (`SecurityConfig`)

| Section | Key fields & defaults (`DefaultConfig` / `BoolVal`) | Component page |
| --- | --- | --- |
| `strict_audit_boot` | `false` (`true` in example): fail daemon startup on `CRITICAL` preflight findings | [Config loader](../components/config-loader.md) |
| `tofu` | `enabled` (`true`), `store_path` (`<data>/tofu.json`), `pin_new_as_quarantined` (`false`) | [Discovery and TOFU](../components/discovery-and-tofu.md) |
| `dlp` | `enabled` (`true`), `max_response_bytes` (`524288`), `entropy_threshold` (`4.5`) | [Inspection and DLP](../components/inspection-and-dlp.md) |
| `taint` | `enabled` (`true`), `semantic_suspend_threshold` (`0.80`), `semantic_block_threshold` (`0.88`), `post_untrusted_sink_call_budget` (`5`) | [Taint and session risk](../components/taint-and-session-risk.md) |
| `detector` | `enabled` (`false`), `binary_path`, `model`, `variant`, `model_dir`, `embed_model_dir`, `fail_mode` (`"escalate"`/`"closed"`/`"open"`) | [Taint and session risk](../components/taint-and-session-risk.md) |
| `hitl` | `timeout` (`"120s"`), `notify_desktop` (`false`), `require_totp_for_destructive` (`false`, `true` in example) | [HITL approvals](../components/hitl-approvals.md) |
| `rate_limit` | `enabled` (`true`), `requests_per_sec` (`20`), `burst` (`40`), `loop_threshold` (`3`), `loop_window` (`"10s"`), `idempotency_ttl` (`"60s"`) | [Inspection and DLP](../components/inspection-and-dlp.md) |
| `audit_sign` | `enabled` (`true`), `private_key_path` (`audit.key`), `public_key_path` (`audit.pub`) | [Audit and telemetry](../components/audit-and-telemetry.md) |

## See also

- [Config loader](../components/config-loader.md) — `DefaultConfig`, `ExpandPath`, and static preflight auditing.
- [Using Outpost with OpenCode](opencode-tutorial.md) — end-to-end configuration walkthrough with OpenCode.
- [Operations guide](operations.md) — secret seeding, TOTP provisioning, and config reloads.
