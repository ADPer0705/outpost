---
type: component
title: Configuration loader
description: The YAML schema, Load/Save semantics, path expansion rules, compiled-in defaults and CLI path derivation that determine which configuration file Outpost reads and writes.
tags: [configuration, yaml, defaults, paths, persistence]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Configuration loader

Configuration is a single YAML document mapped onto `config.Config`. The loader is
deliberately minimal: no schema version, no environment overlay, no include mechanism, no
defaults applied at parse time beyond initializing two maps.

## Schema

```go
type Config struct {
    Server        ServerConfig              `yaml:"server"`
    Secrets       SecretsConfig             `yaml:"secrets"`
    Auth          AuthConfig                `yaml:"auth"`
    Upstreams     map[string]UpstreamConfig `yaml:"upstreams"`
    Policies      map[string]PolicyProfile  `yaml:"policies"`
    Observability ObservabilityConfig       `yaml:"observability"`
}
```

| Key | Struct | Purpose |
| --- | --- | --- |
| `server.listen` | `ServerConfig.Listen` | TCP address for the MCP ingress |
| `server.admin_socket` | `ServerConfig.AdminSocket` | fallback control socket path |
| `secrets.master_key_path` | `SecretsConfig.MasterKeyPath` | hex-encoded 32-byte AES key |
| `secrets.vault_path` | `SecretsConfig.VaultPath` | encrypted secret envelope file |
| `auth.clients` | `AuthConfig.Clients` | `id`, `token_hash`, `policy_profile` |
| `upstreams` | `map[string]UpstreamConfig` | one entry per proxied MCP server |
| `policies` | `map[string]PolicyProfile` | named rule sets |
| `observability.audit_log` | `ObservabilityConfig.AuditLog` | JSONL path, empty disables the file |
| `observability.otel_endpoint` | `ObservabilityConfig.OtelEndpoint` | OTLP/HTTP traces base URL |

`UpstreamConfig` fields: `transport` (`stdio` or `streamable_http`), `command`, `args`,
`url`, `headers`, `env`, `sandbox`, `lifecycle`.

`SandboxConfig` fields: `enabled`, `ro_binds`, `rw_binds`, `network`.

`LifecycleConfig` fields: `mode` (`eager` or `on_demand`), `idle_timeout`, `max_restarts`,
`restart_window`.

`PolicyProfile` fields: `default`, `rules`; each `PolicyRule` has `upstream`, `tools`,
`action`.

There is no `namespace_separator`, no `logging`, no `metrics`, no per-upstream `restart` or
`timeout` key. Documentation that shows those keys describes a different implementation.

## Load

```go
func Load(path string) (*Config, error)
```

1. `os.ReadFile(ExpandPath(path))`.
2. `yaml.Unmarshal(data, &cfg)`.
3. Initialize `Upstreams` and `Policies` to empty maps when nil.

Behavioral consequences:

- **Unknown keys are silently ignored.** `yaml.Unmarshal` is used without
  `KnownFields(true)`, so a typo such as `polices:` or `listen_addr:` produces a config that
  loads successfully and does nothing. This is the single most common configuration
  failure mode.
- **Duplicate keys** inside one mapping are rejected by `yaml.v3` with a
  `mapping key … already defined` error.
- **Duplicate client IDs in the slice are allowed.** Authentication accepts the first hash
  match; policy resolution uses the first ID match.
- **No defaults are applied.** A missing `server.listen` yields an empty address and
  `http.Server` will listen on `":http"`-style default behavior only if `Addr` is empty,
  which Go treats as `:http` (port 80). Always set it.
- A missing file is a hard error. Only `outpost init` and `outpost doctor` handle the
  absence case, and `init` creates the file first.

## Save

```go
func Save(path string, cfg *Config) error
```

1. `MkdirAll(filepath.Dir(target), 0700)`.
2. `yaml.Marshal` the whole struct.
3. Write `<target>.tmp` with mode `0600`.
4. `os.Rename` over the target.

The rename makes the update atomic on the same filesystem. Two caveats:

- An existing file's stricter or looser permissions are replaced by `0600` only because the
  temp file is created fresh; there is no explicit `Chmod` on rename for filesystems that
  preserve the destination mode.
- Comments and key ordering are not preserved. `outpost client add` rewrites the file and
  drops every comment in it. Keep hand-edited configuration in a separate file, or accept
  comment loss.

## Path expansion

`config.ExpandPath` is applied to the config path, `master_key_path`, `vault_path` and every
sandbox bind:

```go
if strings.HasPrefix(p, "~/") { join(home, p[2:]) }
return os.ExpandEnv(p)
```

| Input | Result |
| --- | --- |
| `""` | `""` |
| `~/outpost/config.yaml` | `/home/<user>/outpost/config.yaml` |
| `~` (bare) | `~` (unchanged; no home expansion) |
| `~user/x` | `~user/x` (unchanged) |
| `$HOME/x` | expanded by `os.ExpandEnv` |
| `${XDG_CONFIG_HOME}/x` | expanded |
| `$UNSET/x` | `/x` (undefined variables become empty) |

Note that `os.ExpandEnv` still runs on paths that did **not** start with `~/`, so a literal
`$` in a filename is interpreted as a variable.

## Compiled-in defaults

`config.DefaultConfig(configDir, dataDir, socketPath)` is used only by `outpost init`:

| Field | Default |
| --- | --- |
| `server.listen` | `127.0.0.1:8080` |
| `server.admin_socket` | the `--socket` value in effect |
| `secrets.master_key_path` | `<configDir>/master.key` |
| `secrets.vault_path` | `<configDir>/secrets.enc` |
| `auth.clients` | empty slice |
| `upstreams` | one entry, `example-fs` |
| `policies` | one entry, `dev-standard` |
| `observability.audit_log` | `<dataDir>/audit.jsonl` |
| `observability.otel_endpoint` | empty |

The seeded `example-fs` upstream is a working sample, not a placeholder:

```yaml
example-fs:
  transport: stdio
  command: npx
  args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
  sandbox:
    enabled: true
    ro_binds: [/usr, /lib, /lib64, /bin, /etc/ssl, /etc/pki,
               /etc/resolv.conf, /run/systemd/resolve, /etc/crypto-policies,
               /etc/nsswitch.conf, /etc/hosts, /etc/host.conf]
    rw_binds: []
    network: true
  lifecycle:
    mode: on_demand
    idle_timeout: 10m
    max_restarts: 5
    restart_window: 1m
```

Sandbox `network: true` in the default is required for `npx` to download the package. If you
preinstall it, set `network: false` to isolate the child.

The seeded policy is:

```yaml
dev-standard:
  default: deny
  rules:
    - upstream: example-fs
      tools: ["read_*", "list_*"]
      action: allow
```

`outpost init` does not create a client, so the default system is closed until you run
`outpost client add NAME`.

## Where the CLI looks

Two global flags are resolved when the command tree is built, before any subcommand runs:

| Flag | Resolution order |
| --- | --- |
| `--config`, `-c` | explicit flag → default `os.UserConfigDir()/outpost/outpost.yaml` → literal `outpost.yaml` if `UserConfigDir` fails |
| `--socket`, `-s` | explicit flag → `$XDG_RUNTIME_DIR/outpost/admin.sock` → `os.TempDir()/outpost-<uid>.sock` |

On a typical Linux desktop that is `~/.config/outpost/outpost.yaml` and
`/run/user/1000/outpost/admin.sock`; on a system without `XDG_RUNTIME_DIR`, `/tmp/outpost-1000.sock`.

The daemon falls back to `server.admin_socket` only when `daemon.New` receives an empty
socket path. The CLI always passes a non-empty default, so **`server.admin_socket` is
effectively dead configuration when Outpost is started with `outpost serve`**. It matters
only for embedders that call `daemon.New(version, config, "", nil)` directly.

## What init writes

`outpost init`:

1. Refuses to continue when the config exists and `--force` was not given:
   `config already exists at <path> (use --force to overwrite)`.
2. Creates the config directory (`0700`) and `~/.local/share/outpost` (`0700`).
3. Generates `<configDir>/master.key` if absent or when forcing.
4. Opens the vault and writes an empty encrypted map if the vault file is absent or forcing.
5. Saves the default config, overwriting any existing file when forcing.

`--force` regenerates the master key, which permanently invalidates every secret already
stored in the vault. Existing client tokens remain valid because they live in the config,
not the vault.

## Examples and tests

`internal/config/outpost.example.yaml` is a hand-written example that matches the schema
except for the `admin_socket` path, which is machine-specific. It is not loaded by any code
and not covered by tests.

There are no unit tests in `internal/config`. Loader behavior is exercised indirectly by
every package that constructs a `config.Config` literal in tests.

## See also

- [Configuration reference](../guides/configuration.md) — annotated schema and examples.
- [CLI reference](../reference/cli.md) — flag defaults and output.
- [Operations guide](../guides/operations.md) — init and reload workflows.
