---
type: guide
title: Configuration reference
description: Field-by-field reference for every key the Go configuration structs accept, with defaults, failure modes, sandbox bind guidance, policy patterns and a complete working example.
tags: [configuration, yaml, reference, sandbox, policy, secrets]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-f42f58941c9d73aeae96953f
    resource: repo://internal/audit/audit.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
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
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Configuration reference

One YAML file, one document, mapped onto `config.Config`. Every key below exists in the
structs; anything else is silently ignored. Start from `outpost init` output and edit, or
copy `internal/config/outpost.example.yaml`.

## Skeleton

```yaml
server:
  listen: "127.0.0.1:8080"
  admin_socket: "/run/user/1000/outpost/admin.sock"

secrets:
  master_key_path: "~/.config/outpost/master.key"
  vault_path: "~/.config/outpost/secrets.enc"

auth:
  clients:
    - id: "opencode-local"
      token_hash: "sha256:…"
      policy_profile: "dev-standard"

upstreams:
  <name>:
    transport: "stdio" | "streamable_http"
    # ... transport-specific fields

policies:
  <profile>:
    default: "deny"
    rules:
      - upstream: "<glob>"
        tools: ["<glob>", …]
        action: "allow" | "deny"

observability:
  audit_log: "~/.local/share/outpost/audit.jsonl"
  otel_endpoint: ""
```

## server

| Key | Type | Default from `init` | Meaning |
| --- | --- | --- | --- |
| `listen` | string | `127.0.0.1:8080` | TCP address for the MCP ingress |

`admin_socket` exists in the struct but is dead configuration for `outpost serve`; the CLI
always supplies its own default `--socket`. See
[Configuration loader](../components/config-loader.md#where-the-cli-looks).

Failure modes:

- Empty `listen` makes Go listen on `:http` (port 80), usually a permission error.
- Binding a non-loopback address exposes the proxy to the network with bearer-token
  protection only.
- Changing `listen` requires a full restart; `SIGHUP` does not rebind.

## secrets

| Key | Type | Meaning |
| --- | --- | --- |
| `master_key_path` | path | 32-byte hex AES key, mode `0600` |
| `vault_path` | path | encrypted secret envelope |

Paths run through `ExpandPath`: leading `~/` becomes the home directory, then `os.ExpandEnv`
runs. Both are required for any command that touches the vault.

## auth

`auth.clients` is a list; order matters only for duplicate IDs.

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | identity used in policy and audit |
| `token_hash` | string | `sha256:<64 hex>` of the full bearer token |
| `policy_profile` | string | key in `policies` |

Generate entries with `outpost client add NAME --profile PROFILE` rather than by hand; the
command prints the raw token once.

```yaml
auth:
  clients:
    - id: "opencode-local"
      token_hash: "sha256:0f4c…"
      policy_profile: "dev-standard"
    - id: "ci-runner"
      token_hash: "sha256:9ab1…"
      policy_profile: "readonly"
```

A client with an empty or misspelled `policy_profile` authenticates but is denied every tool.

## upstreams

`upstreams` is a map. The key becomes the namespace prefix, the supervisor name and the
control-plane identifier.

**Name rules (enforced only by behavior):**

- Must not contain `__`; `tools/call` splits the qualified name on the first `__`, so
  `my__server` would resolve to upstream `my`.
- Should not contain `/`, which breaks control-plane URLs.
- Case-sensitive; `GitHub` and `github` are different upstreams.

### Common fields

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `transport` | string | `""` (error) | exactly `stdio` or `streamable_http` |
| `command` | string | `""` | stdio executable |
| `args` | list of string | `[]` | stdio arguments |
| `url` | string | `""` | HTTP endpoint |
| `headers` | map string→string | `{}` | HTTP headers, resolved through the vault |
| `env` | map string→string | `{}` | stdio environment, resolved through the vault |
| `sandbox` | object | disabled | stdio Bubblewrap settings |
| `lifecycle` | object | see below | start mode and restart policy |

There is no `timeout`, `restart`, `bearer_credential` or `oauth` key. The per-call timeout is
a constant, restart policy lives under `lifecycle`, and HTTP auth is just a header.

### sandbox

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | wrap the command in `bwrap` |
| `ro_binds` | list of path | `[]` | read-only host mounts |
| `rw_binds` | list of path | `[]` | read-write host mounts |
| `network` | bool | `false` | keep host network instead of `--unshare-net` |

Omission is not "safe default" in the way it looks: `enabled: false` runs the child with the
full host environment, filesystem and network. `network: false` on a package-manager command
(`npx`, `uvx`) means the child cannot download anything and must rely on a preinstalled
package.

Minimal read-only set that lets a dynamically linked Node or Python process start:

```yaml
sandbox:
  enabled: true
  ro_binds:
    - /usr
    - /lib
    - /lib64
    - /bin
    - /etc/ssl
    - /etc/pki
    - /etc/resolv.conf
    - /etc/nsswitch.conf
    - /etc/hosts
    - /etc/host.conf
  rw_binds: []
  network: true
```

Add a workspace for tools that must read data:

```yaml
  rw_binds:
    - /srv/data            # writable
```

A read-only data directory uses `ro_binds` instead. Nonexistent `ro_binds` entries are
skipped silently; nonexistent `rw_binds` entries make bwrap fail. `~/` and `$VAR` expand.

### lifecycle

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | string | `""` = on-demand | `eager` starts with the daemon; anything else is lazy |
| `idle_timeout` | duration | `""` = never | stop an idle on-demand upstream after this |
| `max_restarts` | int | `5` when ≤ 0 | failures within the window before `FAILED` |
| `restart_window` | duration | `1m` when invalid | window for counting failures |

Durations use Go syntax: `500ms`, `10s`, `1m30s`, `2h`. An unparseable `idle_timeout`
disables reaping; an unparseable `restart_window` falls back to one minute.

```yaml
lifecycle:
  mode: on_demand
  idle_timeout: 10m
  max_restarts: 3
  restart_window: 2m
```

### stdio example

```yaml
upstreams:
  filesystem:
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    env:
      LOG_LEVEL: info
    sandbox:
      enabled: true
      ro_binds: [/usr, /lib, /lib64, /bin, /etc/ssl, /etc/resolv.conf,
                 /etc/nsswitch.conf, /etc/hosts]
      rw_binds: [/srv/data]
      network: true
    lifecycle:
      mode: on_demand
      idle_timeout: 10m
```

### HTTP example

```yaml
upstreams:
  remote-docs:
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer secret://remote_docs_token"
      X-Tenant: "homelab"
    lifecycle:
      mode: eager
      max_restarts: 2
      restart_window: 5m
```

Header values are sent verbatim after resolution. The transport adds
`Content-Type: application/json` and `Accept: application/json, text/event-stream` **before**
your headers, so your map can override them.

## policies

| Key | Type | Meaning |
| --- | --- | --- |
| `default` | string | `allow` permits unmatched calls; anything else denies |
| `rules` | list | ordered; first match wins |

Each rule:

| Key | Type | Meaning |
| --- | --- | --- |
| `upstream` | glob | matched against the upstream map key |
| `tools` | list of glob | matched against the unprefixed tool name |
| `action` | string | `allow` or anything else for deny |

```yaml
policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "filesystem"
        tools: ["read_*", "list_*"]
        action: "allow"
      - upstream: "github"
        tools: ["delete_*", "merge_*"]
        action: "deny"
      - upstream: "github"
        tools: ["*"]
        action: "allow"
```

Patterns use `filepath.Match` syntax; `*` does not cross `/`, but tool names rarely contain
slashes. Put deny rules before broad allow rules. Full semantics:
[Authorization](../components/authorization.md).

A profile referenced by a client but missing from this map denies everything with
`policy profile "<name>" not defined`.

## observability

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `audit_log` | path | `""` = no file | JSONL audit trail |
| `otel_endpoint` | URL | `""` = disabled | OTLP/HTTP traces base URL |

```yaml
observability:
  audit_log: "~/.local/share/outpost/audit.jsonl"
  otel_endpoint: "http://127.0.0.1:4318"
```

`/v1/traces` is appended unless already present. There is no metrics or logging section; log
output is plain `fmt` to stdout/stderr.

## Complete example

```yaml
server:
  listen: "127.0.0.1:8080"

secrets:
  master_key_path: "~/.config/outpost/master.key"
  vault_path: "~/.config/outpost/secrets.enc"

auth:
  clients:
    - id: "opencode-local"
      token_hash: "sha256:0f4c…"
      policy_profile: "dev-standard"

upstreams:
  filesystem:
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"]
    sandbox:
      enabled: true
      ro_binds: [/usr, /lib, /lib64, /bin, /etc/ssl, /etc/resolv.conf,
                 /etc/nsswitch.conf, /etc/hosts]
      rw_binds: [/srv/data]
      network: true
    lifecycle:
      mode: on_demand
      idle_timeout: 15m

  github:
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer secret://github_token"
    lifecycle:
      mode: eager
      max_restarts: 5
      restart_window: 1m

policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "filesystem"
        tools: ["read_*", "list_*"]
        action: "allow"
      - upstream: "github"
        tools: ["*"]
        action: "allow"

observability:
  audit_log: "~/.local/share/outpost/audit.jsonl"
  otel_endpoint: ""
```

With this file, an agent sees `filesystem__read_file`, `filesystem__list_directory` and every
`github__*` tool, and nothing else.

## Silently ignored input

These appear in older documentation and do nothing here:

| Key | Effect |
| --- | --- |
| `namespace_separator` | ignored; separator is `__` |
| `logging.*` | ignored; no logging section exists |
| `metrics.*` | ignored; no metrics endpoint |
| `security.*` | ignored; no inspection pipeline |
| `upstreams.<n>.restart` | ignored; use `lifecycle` |
| `upstreams.<n>.timeout` | ignored; timeout is a constant |
| `upstreams.<n>.auth` | ignored; use `headers` + vault |
| `authorization.*` | ignored; use `policies` |
| `agents` | ignored; use `auth.clients` |
| `credentials` | ignored; use `secrets` + vault |

Because unknown keys are not rejected, a misspelled key produces no warning at any log level.
After editing, run `outpost doctor` and `outpost policy check` to confirm the intended
behavior.

## Validation checklist

```bash
# config parses, key perms are 0600, vault decrypts, bwrap works
outpost doctor

# effective decision for one client and tool
outpost policy check opencode-local filesystem read_file

# diff the running daemon against the file
outpost status
```

## See also

- [Configuration loader](../components/config-loader.md) — parse and save semantics.
- [Authorization](../components/authorization.md) — rule evaluation.
- [Transport](../components/transport.md) — sandbox flags in detail.
- [Troubleshooting](troubleshooting.md) — when a setting appears to do nothing.
