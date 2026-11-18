---
type: reference
title: CLI reference
description: Complete command tree for the outpost binary, with global flags, per-command arguments, human and JSON output shapes, and which commands require a running daemon.
tags: [cli, reference, commands, flags, json-output]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-af9b71c9cf0a0ea48bb9bd95
    resource: repo://cmd/outpost/main.go
  - id: openwiki-source-c668ab2b8ba91e0384027acd
    resource: repo://internal/cli/audit.go
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-3b25d5e2242cba34aedba12a
    resource: repo://internal/cli/policy.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-e30e1a4fc9fd25024e88be04
    resource: repo://internal/cli/secret.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# CLI reference

`outpost` is a Cobra command tree. There is one binary and no plugin mechanism. Every command
either reads local files or calls the control socket; none of them speak MCP.

## Global flags

These are persistent flags on the root command and therefore accepted anywhere:

| Flag | Short | Default | Meaning |
| --- | --- | --- | --- |
| `--config` | `-c` | `os.UserConfigDir()/outpost/outpost.yaml` | config file for this invocation |
| `--socket` | `-s` | `$XDG_RUNTIME_DIR/outpost/admin.sock`, else `os.TempDir()/outpost-<uid>.sock` | control socket |
| `--json` | — | false | machine-readable stdout |
| `--version` | `-v` | — | print the version and exit |
| `--help` | `-h` | — | usage for any command |

On a typical Linux desktop the defaults resolve to
`/home/you/.config/outpost/outpost.yaml` and `/run/user/1000/outpost/admin.sock`.

`--config` is expanded by `config.ExpandPath` (leading `~/`, then environment variables).
`--socket` is used verbatim.

## Command tree

```
outpost
├── audit
│   └── tail        [--lines N] [--follow]
├── client
│   ├── add NAME    [--profile P]
│   ├── ls
│   └── rm NAME
├── completion      bash|zsh|fish|powershell
├── doctor
├── help            [command]
├── init            [--force]
├── policy
│   └── check CLIENT UPSTREAM TOOL
├── reload
├── secret
│   ├── set NAME [VALUE]
│   ├── ls
│   └── rm NAME
├── serve
├── status
├── upstream
│   ├── ls
│   ├── start NAME
│   ├── stop NAME
│   └── restart NAME
└── version
```

## Exit behavior

| Condition | Exit code | Output |
| --- | --- | --- |
| success | 0 | command-specific |
| any `RunE` error | 1 | `error: <message>` on stderr, or `{"error":"<message>"}` on stdout with `--json` |

Exit code 2 is not produced anywhere. Cobra's usage errors (`unknown command`, missing args)
go through the same `Execute` error path and also exit 1, with usage suppressed by
`SilenceUsage` and `SilenceErrors`.

With `--json`, `main` prints the error as pretty JSON:

```json
{
  "error": "connect to daemon (/run/user/1000/outpost/admin.sock): … (is `outpost serve` running?)"
}
```

`outpost doctor --json` can print its result object **and then** an error object when checks
fail, because it writes the report before returning the error. Parse line by line, or accept
the second object as the failure signal.

## Daemon dependency

| Command | Needs a running daemon | Reads/writes |
| --- | --- | --- |
| `serve` | no (is the daemon) | config, vault, audit file |
| `status` | yes | control socket |
| `upstream ls/start/stop/restart` | yes | control socket |
| `reload` | yes | control socket (daemon rereads config) |
| `audit tail` | yes | control socket |
| `init` | no | config, master key, vault |
| `client add/ls/rm` | no | config |
| `secret set/ls/rm` | no | config + vault |
| `policy check` | no | config |
| `doctor` | no | config, vault, host |
| `version`, `help`, `completion` | no | nothing |

## serve

```
outpost serve
```

No flags beyond the globals. Loads config, opens the vault, starts the control server and the
HTTP listener, starts eager upstreams, and blocks until `SIGINT`/`SIGTERM`. `SIGHUP` reloads.

Startup line:

```
Outpost 1.0.0 listening on http://127.0.0.1:8080 (control: /run/user/1000/outpost/admin.sock)
```

`--json` has no effect.

## init

```
outpost init [--force]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--force` | false | overwrite config, regenerate master key, reinitialize vault |

Human output:

```
Initialized Outpost:
  Config:     /home/you/.config/outpost/outpost.yaml
  Master Key: /home/you/.config/outpost/master.key (0600)
  Vault:      /home/you/.config/outpost/secrets.enc (0600)
```

JSON output:

```json
{"status":"initialized","config":"/home/you/.config/outpost/outpost.yaml",
 "master_key":"/home/you/.config/outpost/master.key",
 "vault":"/home/you/.config/outpost/secrets.enc"}
```

## doctor

```
outpost doctor
```

Runs five checks and prints one line each:

```
[OK]   bwrap_binary     /usr/bin/bwrap
[OK]   bwrap_sandbox    unprivileged PID/mount namespace functional
[OK]   config_file      /home/you/.config/outpost/outpost.yaml
[OK]   master_key       /home/you/.config/outpost/master.key (0600)
[OK]   secret_vault     2 secrets decrypted OK
```

JSON:

```json
{"healthy":true,"checks":[{"name":"bwrap_binary","ok":true,"detail":"/usr/bin/bwrap"}]}
```

Returns an error (exit 1) when `healthy` is false. `--json` still prints the report first.

## client

### client add

```
outpost client add <client-id> [--profile <profile>]
```

| Argument/flag | Default | Meaning |
| --- | --- | --- |
| `<client-id>` | required | ID used in policy and audit |
| `--profile` | `dev-standard` | key in `policies` |

Human:

```
Client "opencode-local" registered (profile: dev-standard)
Bearer Token (save now, shown once): op_live_3f9c…
```

JSON:

```json
{"id":"opencode-local","profile":"dev-standard","token":"op_live_3f9c…"}
```

The token is 24 random bytes hex-encoded with an `op_live_` prefix. Only
`sha256:<hex>` is stored. Adding an existing ID fails with
`client "<id>" already exists`.

### client ls

```
outpost client ls
```

Human: one line per client, `%-20s profile=%s`. JSON: `{"clients":[{"id","token_hash","policy_profile"}]}`.

### client rm

```
outpost client rm <client-id>
```

Human: `Revoked client "<id>"`. JSON: `{"status":"deleted","id":"<id>"}`. Removing an unknown
ID fails with `client "<id>" not found`.

## secret

### secret set

```
outpost secret set <name> [value]
```

With one positional argument, reads one line from stdin and strips trailing `\r\n`. With two,
uses the value verbatim. An empty value is allowed.

Human: `Stored secret "<name>" (reference as secret://<name>)`.
JSON: `{"status":"stored","name":"…","ref":"secret://…"}`.

### secret ls

```
outpost secret ls
```

Human: `<name>\t(secret://<name>)` per line, or `No secrets stored.` JSON:
`{"secrets":["a","b"]}` (names only, sorted).

### secret rm

```
outpost secret rm <name>
```

Human: `Deleted secret "<name>"`. JSON: `{"status":"deleted","name":"…"}`. Missing name →
`secret "<name>" not found`.

## policy

### policy check

```
outpost policy check <client-id> <upstream> <tool>
```

Human:

```
ALLOW  (profile=dev-standard, rule=rule[1] (github:* -> allow), reason=matched explicit allow rule)
```

JSON:

```json
{"allowed":true,"profile":"dev-standard","matched_rule":"rule[1] (github:* -> allow)",
 "reason":"matched explicit allow rule"}
```

The upstream and tool are unqualified (`github`, `search_code`), not `github__search_code`.
This calls the same evaluator as live traffic.

## upstream

All four subcommands require the daemon.

### upstream ls

Human: `<name> <transport> state=<STATE> pid=<pid> tools=<n>`.

JSON: `{"upstreams":[{"name","transport","state","pid","tool_count","restart_count","last_error","last_healthy_at"}]}`.

### upstream start | stop | restart

```
outpost upstream start <name>
outpost upstream stop <name>
outpost upstream restart <name>
```

Human: `Upstream "<name>": <action> OK`.
JSON: `{"status":"ok","upstream":"<name>","action":"<action>"}`.

`start` on a healthy upstream succeeds without doing anything. `stop` on a stopped upstream
succeeds. Unknown names fail with `unknown upstream "<name>"`.

## status

```
outpost status
```

Human:

```
Outpost 1.0.0  (PID 48211, uptime 1734s)
Ingress: http://127.0.0.1:8080
Socket:  /run/user/1000/outpost/admin.sock

  filesystem         stdio            state=HEALTHY      tools=11 restarts=0
```

JSON: the full `DaemonStatus` object, including `last_error` and `last_healthy_at`, which the
human form omits.

## reload

```
outpost reload
```

Human: `Configuration reloaded.` JSON: `{"status":"reloaded"}`.

Equivalent to `kill -HUP <pid>`. Changes to `server.listen`, the audit path, the master key or
the vault path are not applied.

## audit tail

```
outpost audit tail [--lines N] [--follow]
```

| Flag | Short | Default | Meaning |
| --- | --- | --- | --- |
| `--lines` | `-n` | 20 | historical entries from the in-memory ring (max 100) |
| `--follow` | `-f` | false | keep streaming |

Human:

```
16:22:41.193  ALLOW  [opencode-local]  filesystem__read_file              (12ms)
```

JSON: one `audit.Event` object per line.

`Ctrl-C` exits with status 0. The command has no `--upstream` or `--verdict` filter.

## version

```
outpost version
```

Prints `version.String()`: `1.0.0` or `1.0.0 (34cb334)`. Ignores `--json`. `outpost --version`
prints the bare version.

## completion and help

```
outpost completion bash|zsh|fish|powershell
outpost help [command]
```

Cobra-generated; no custom behavior. Completion scripts are written to stdout.

## Examples

```bash
# first run
outpost init
outpost doctor
outpost client add claude | tee /tmp/client.txt

# local secret, local policy check
printf 'ghp_x\n' | outpost secret set github_token
outpost policy check claude github search_code

# running daemon
outpost status
outpost upstream ls
outpost upstream restart filesystem
outpost audit tail -f

# everything as JSON, one file
outpost status --json > /tmp/status.json
```

## See also

- [Operations guide](../guides/operations.md) — procedures using these commands.
- [Control plane](../components/control-plane.md) — the API behind daemon commands.
- [Error codes](errors.md) — messages and exit behavior.
