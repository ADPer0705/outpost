---
type: guide
title: Using Outpost with OpenCode
description: End-to-end tutorial for configuring Outpost as a sandboxed MCP security proxy for OpenCode, covering setup, vault secrets, opencode.json, tool discovery, HITL approvals, TOFU recovery, session resets, and audit verification.
tags:
  - opencode
  - tutorial
  - mcp
  - security
  - hitl
  - tofu
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T06:34:42.962Z
sources:
  - id: openwiki-source-2d9891d1b660dae261c1e640
    resource: repo://internal/cli/approvals.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Using Outpost with OpenCode

Outpost sits between OpenCode and your MCP servers as a single, policy-enforced **Streamable HTTP** proxy on `http://127.0.0.1:30000/mcp`. Instead of letting OpenCode spawn un-sandboxed MCP child processes or hold raw API tokens directly in `opencode.json`, OpenCode authenticates to Outpost with one Bearer token while Outpost handles sandboxing, secret injection, least-privilege policies, HITL approvals, TOFU pinning, DLP redaction, and tamper-evident audit logging.

> **Scope note:** Outpost proxies **MCP tools** (`tools/list` and `tools/call`) over Streamable HTTP. OpenCode connects to Outpost as a remote MCP server; all local `stdio` and remote `streamable_http` upstreams remain managed behind Outpost.

## 1. Prerequisites and Host Check

Ensure `outpost` is installed (see [Quickstart](../quickstart.md)), then verify host readiness and initialize default config, master key, and encrypted vault:

```bash
# 1. Inspect kernel sandboxing (Landlock, seccomp), bwrap/pasta availability, and host state
outpost doctor

# 2. Initialize ~/.config/outpost/outpost.yaml, master.key, and secrets.enc
outpost init
```

If `outpost doctor` reports missing `bwrap` or `pasta`, install `bubblewrap` and `passt` (or disable `sandbox.enabled` only on non-Linux hosts if you accept running without OS sandboxing).

## 2. Store Upstream Credentials in the Vault

Never put raw upstream API keys or database passwords in `opencode.json` or plaintext `outpost.yaml`. Store them in Outpost's encrypted AES-256-GCM vault (`~/.config/outpost/secrets.enc`):

```bash
# Prompts securely without echoing the secret
outpost secret set github_pat
outpost secret set remote_docs_token

# Verify secret names (values are never printed)
outpost secret ls
```

In `outpost.yaml`, reference stored secrets via `"secret://<name>"` inside `env` or `headers` (for example, `GITHUB_PERSONAL_ACCESS_TOKEN: "secret://github_pat"` or `Authorization: "Bearer secret://remote_docs_token"`).

## 3. Configure Upstreams and Least-Privilege Policies

Edit `~/.config/outpost/outpost.yaml` (created by `outpost init`, modeled on `internal/config/outpost.example.yaml`) to define your MCP upstreams and a `policies` profile for OpenCode:

```yaml
server:
  listen: "127.0.0.1:30000"
  admin_socket: "/run/user/1000/outpost/admin.sock"
  max_body_bytes: 4194304

upstreams:
  github:
    transport: "stdio"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-github"]
    trust: "trusted"
    sensitivity: "internal"
    sandbox:
      enabled: true
      ro_binds:
        ["/usr", "/lib", "/lib64", "/bin", "/etc/ssl", "/etc/pki", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts"]
      rw_binds: []
      network: true
      allowed_domains: ["api.github.com", "registry.npmjs.org"]
      seccomp: true
      landlock: true
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: "secret://github_pat"
    lifecycle:
      mode: "on_demand"
      idle_timeout: "10m"
      max_restarts: 5
      restart_window: "1m"

  remote-docs:
    transport: "streamable_http"
    url: "https://mcp.example.com/mcp"
    trust: "untrusted"
    sensitivity: "public"
    headers:
      Authorization: "Bearer secret://remote_docs_token"

policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "github"
        tools: ["search_*", "get_*", "list_*"]
        action: "allow"
        max_tier: "TIER_0_READ"
      - upstream: "remote-docs"
        tools: ["*"]
        action: "allow"
        max_tier: "TIER_0_READ"
```

Key settings to tune for OpenCode:

- **`policies.<profile>.default: "deny"`**: Enforces default-deny so only explicitly matched upstreams and tool globs are exposed to OpenCode in `tools/list`.
- **`max_tier`**: Caps allowed tool risk (`TIER_0_READ`, `TIER_1_WRITE_LOW`, `TIER_2_WRITE_HIGH`, `TIER_3_DESTRUCTIVE`). Higher tiers can require `action: "ask"` for interactive HITL approval.
- **`trust` and `sensitivity`**: Marking external servers like `remote-docs` as `trust: "untrusted"` enables session taint tracking so untrusted outputs cannot silently drive sensitive writes later in the same session.
- **Strict validation**: Always run `outpost preflight --strict` before starting the daemon:

```bash
outpost preflight --strict
```

See [Configuration Guide](configuration.md) for all config fields and defaults.

## 4. Provision an OpenCode Client Token

Register a dedicated client identity bound to your policy profile:

```bash
outpost client add opencode-local --profile dev-standard
```

Outpost prints a one-time `op_live_<48-hex>` Bearer token and stores only its `sha256:<hex>` digest in `outpost.yaml`. Export the token in your shell environment (never hardcode it in committed project configs):

```bash
export OUTPOST_TOKEN="op_live_..."
```

> If `security.hitl.require_totp_for_destructive` is enabled and you plan to use `TIER_3_DESTRUCTIVE` tools with `action: "ask"`, enroll TOTP once with `outpost totp init`.

## 5. Start the Outpost Daemon

Start Outpost in the foreground (or run it as a systemd user service):

```bash
# Foreground
outpost serve

# Or via systemd user unit
make service-install
systemctl --user enable --now outpost
```

In a second terminal, confirm the daemon is healthy:

```bash
outpost status
outpost upstream ls
```

## 6. Connect OpenCode (`opencode.json`)

Configure Outpost as a **remote** MCP server in your global OpenCode config (`~/.config/opencode/opencode.json`) or per-project `opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "outpost": {
      "type": "remote",
      "url": "http://127.0.0.1:30000/mcp",
      "oauth": false,
      "headers": {
        "Authorization": "Bearer {env:OUTPOST_TOKEN}"
      }
    }
  }
}
```

Why `"oauth": false` matters: Outpost authenticates clients with static `op_live_...` Bearer tokens and rejects unauthenticated requests with HTTP `401`. Setting `"oauth": false` ensures OpenCode sends the `Authorization: Bearer {env:OUTPOST_TOKEN}` header directly instead of attempting automatic OAuth metadata discovery.

Verify OpenCode sees the Outpost MCP server:

```bash
opencode mcp list
```

### How Tool Naming Works in OpenCode

Outpost aggregates all allowed tools across your configured upstreams into one namespaced catalog using `<upstream>__<tool>` (double underscore). For example:

- `github__search_repositories`
- `github__get_file_contents`
- `remote-docs__search_docs`

Note that OpenCode receives a filtered `tools/list`: tools blocked by policy (`default: "deny"` or rule `action: "deny"`) or quarantined by TOFU are not advertised to OpenCode at all.

## 7. Everyday Workflows While Using OpenCode

### Approving or Denying Suspended HITL Tool Calls

When OpenCode invokes a tool whose policy or risk escalation triggers `ask` (for example, `TIER_1_WRITE_LOW`/`TIER_2_WRITE_HIGH` writes, `TIER_3_DESTRUCTIVE` operations, or taint-escalated calls), the tool call blocks waiting for your decision until `security.hitl.timeout` (default `120s`).

Inspect and decide from another terminal:

```bash
# List pending approvals (shows ID, client, upstream__tool, tier, reason, and redacted args)
outpost approvals

# Approve a standard prompt
outpost approve <approval-id>

# Approve a TIER_3_DESTRUCTIVE prompt when require_totp_for_destructive is true
outpost approve <approval-id> --otp 123456

# Or reject the call (with an optional reason sent back to OpenCode)
outpost deny <approval-id> --reason "Not needed for this task"
```

### Handling TOFU Schema Drift / Quarantine

On first contact with an upstream, Outpost pins its tool definitions (`tofu.json`). If an upstream later adds, removes, or mutates a tool schema or description (possible rug-pull or upstream package upgrade), Outpost quarantines that tool and blocks calls until you review it:

```bash
# Inspect pinned and quarantined tools
outpost tofu ls

# If the upstream change is legitimate, re-trust and unquarantine it
outpost tofu trust <upstream>__<tool>

# Or clear pins for a specific upstream so it re-pins on next discovery
outpost tofu reset <upstream>
```

### Resetting Tainted Sessions

If OpenCode reads from an `untrusted` upstream (or triggers semantic prompt-injection detection via the detector sidecar), Outpost taints the MCP session and enforces `post_untrusted_sink_call_budget` or suspends/blocks risky sink calls. After finishing or abandoning that untrusted context:

```bash
# Inspect active MCP sessions and taint/risk state
outpost session ls

# Clear session taint/risk after review (or restart OpenCode's MCP session)
outpost session reset <session-id>
```

### Hot-Reloading Policy or Upstream Changes

After editing `outpost.yaml` (for example, adding a new tool glob or client), validate first and reload without restarting OpenCode:

```bash
outpost preflight --strict && outpost reload
```

Note that `server.listen` and `server.admin_socket` changes require a full daemon restart rather than `outpost reload`.

### Watching and Verifying the Signed Audit Log

Monitor tool decisions, DLP redactions, HITL actions, and errors in real time, and periodically verify the Ed25519 hash chain:

```bash
# Stream audit events live
outpost audit tail -f

# Verify cryptographic integrity of the audit log chain
outpost audit verify
```

## Next Steps

- [Configuration Guide](configuration.md) — full `outpost.yaml` schema reference
- [CLI Reference](../reference/cli.md) — every `outpost` subcommand and flag
- [Operations Guide](operations.md) — systemd, log rotation, reloads, and backups
- [Troubleshooting Guide](troubleshooting.md) — diagnosing `401`, `403`, quarantine, and sandbox errors
