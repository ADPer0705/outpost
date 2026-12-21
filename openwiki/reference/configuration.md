---
type: reference
title: Configuration reference
description: Every outpost.yaml key with defaults and reload behavior — server, secrets, auth, upstreams, policies, observability, and security sections.
tags: [reference, configuration, yaml]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-681b2e78a46858a949d2b5c2
    resource: repo://internal/config/doc.go
  - id: openwiki-source-7c3968e1531f194a875dfbfe
    resource: repo://internal/config/types.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Configuration reference

Source of truth in the repo: `internal/config/outpost.example.yaml` (annotated) and the starter config from `outpost init` (no upstreams, deny-by-default `dev-standard` profile with no rules, `strict_audit_boot: true`). Loading is strict — unknown/duplicate keys and trailing YAML documents are rejected. `*bool` toggles default **true** when omitted (`BoolVal`); plain bools default false. Paths keep `~/`/`$VAR` forms until expanded at point of use.

**Reload column:** 🔁 = hot reload · ♻️ = upstream restart · ⛔ = daemon restart.

## `server`

| Key | Default | Reload | Meaning |
|---|---|---|---|
| `listen` | `127.0.0.1:30000` | ⛔ | MCP Streamable HTTP listener. Non-loopback without `allowed_hosts` is a HIGH preflight finding. |
| `ui_listen` | _(empty)_ | ⛔ | Embedded UI loopback address (`127.0.0.1`/`::1`/`localhost` only). Setting it enables the daemon UI. |
| `admin_socket` | XDG runtime path | ⛔ | Control-plane Unix socket. |
| `allowed_hosts` / `allowed_origins` | — | 🔁 | DNS-rebinding `Host`/`Origin` allowlists. |
| `max_body_bytes` | 4 MiB (4194304) | 🔁 | Hard ingress body cap; over-limit → `413`. |
| `require_session_id` | false | 🔁 | Require `Mcp-Session-Id` on every request. |

## `secrets` / `auth` / `observability`

| Key | Meaning |
|---|---|
| `secrets.master_key_path` / `vault_path` | `0600` master key and AES-256-GCM vault paths (⛔ to repoint). |
| `auth.clients[].id` / `token_hash` (`sha256:<hex>`, `json:"-"`) / `policy_profile` | Bearer clients; plaintext tokens never stored. 🔁 |
| `observability.audit_log` | Signed JSONL audit path (⛔ fallback dir for `tofu.json` too). |

## `upstreams.<name>`

Names must not contain `__`. `transport: "stdio"|"streamable_http"`; `command`/`args` (stdio) or `url` (HTTP); `headers`/`env` maps (both support `secret://`, exact or inline); `trust: trusted|semi_trusted|untrusted`; `sensitivity: public|internal|confidential|secret` (omitted → `internal`); `allow_loopback` (dev-only SSRF bypass).

`sandbox` (♻️): `enabled` (explicit — stdio without it is a CRITICAL preflight finding), `ro_binds`, `rw_binds`, `network`, `allowed_domains` (exact or `*.domain`, optional `:port`), `memory_max_mb`, `max_open_files`, `seccomp`/`landlock` (`*bool`, default true when the kernel supports them).

`lifecycle` (🔁 for add/remove, ♻️ otherwise): `mode: eager|on_demand`, `idle_timeout`, `max_restarts` (5), `restart_window` (`1m`).

`tls`: `ca_file`, `client_cert`, `client_key` (mTLS; TLS 1.2+ enforced). `oauth`: `token_url`, `client_id`, `client_secret` (`secret://` ok), `resource` (RFC 8707), `scopes`, `grant_type: client_credentials|token_exchange`, `subject_token` (`secret://` ok). Structural OAuth fields are ♻️; cached tokens flush on 🔁.

## `policies.<profile>`

`default: allow|deny|ask` (unrecognized → deny), `rules[]`: `upstream` + `tools` glob lists (first match wins), `action: allow|deny|ask`, optional `max_tier: TIER_0_READ|TIER_1_WRITE|TIER_2_EXEC|TIER_3_DESTRUCTIVE`. Invalid `max_tier` fails closed. 🔁

## `security`

| Section | Keys and defaults | Reload |
|---|---|---|
| _(root)_ | `strict_audit_boot` (starter: true); `accepted_risks[]: {code, target, reason}` — exact-match waivers, never for hard invariants | 🔁 (gate) |
| `tofu` | `enabled` (*bool→true), `store_path` (default `<dir(audit_log)>/tofu.json`), `pin_new_as_quarantined` | ⛔ |
| `dlp` | `enabled` (→true), `max_response_bytes` (524288), `entropy_threshold` (4.5) | 🔁 |
| `taint` | `enabled` (→true), `semantic_suspend_threshold` (0.80), `semantic_block_threshold` (0.88), `post_untrusted_sink_call_budget` (5) | 🔁 |
| `detector` | `enabled` (false in starter until `outpost model pull`), `model_dir`, `fail_mode: escalate\|closed\|open` (default escalate) | ⛔ |
| `hitl` | `timeout` (`120s`), `notify_desktop`, `require_totp_for_destructive` (starter: `false`; `outpost.example.yaml`: `true`) | 🔁 (gate vault) |
| `rate_limit` | `enabled` (→true), `requests_per_sec` (20), `burst` (40), `loop_threshold` (3), `loop_window` (`10s`), `idempotency_ttl` (`60s`) | 🔁 |
| `audit_sign` | `enabled` (→true), `private_key_path`/`public_key_path` (default `audit.key`/`audit.pub` beside master key) | ⛔ |

## Footguns

- Policy rules are first-match: a wildcard `allow` placed first shadows every later `deny`.
- `policy check` cannot validate live `max_tier` outcomes (empty runtime tier).
- `streamable_http` upstreams and network-enabled sandboxes always compile tools as `ExfilSink`, even for read tools — policies should treat them accordingly.
- `Load` does not run the security-severity audit; that is `preflight`'s job (`doctor`, strict boot). Validation ≠ safety: run `outpost doctor --strict` after edits.
