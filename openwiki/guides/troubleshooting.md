---
type: guide
title: Troubleshooting
description: Symptom-driven diagnosis for HTTP failures, empty tool lists, policy denials, upstream startup and handshake errors, sandbox problems, vault errors and control-socket issues, with the exact error strings Outpost emits.
tags: [troubleshooting, errors, diagnosis, sandbox, vault, operations]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-1fe4fb9414ad022e4518aa5c
    resource: repo://internal/secrets/vault.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Troubleshooting

Start with the four commands that cover most failures:

```bash
outpost doctor                      # host + config + key + vault
outpost status                      # daemon and upstream states
outpost audit tail --lines 50       # recent verdicts and reasons
outpost policy check <client> <upstream> <tool>
```

Then find your symptom below. Error strings are quoted exactly as the code produces them, so
you can grep for them.

## Quick triage

| Observation | Likely area | Jump to |
| --- | --- | --- |
| `outpost status` cannot connect | daemon not running, wrong `--socket` | [Control socket](#control-socket-unreachable) |
| HTTP 401 | token, hash format | [401 unauthorized](#401-unauthorized) |
| `tools` is `[]` | profile, upstream down, policy | [Empty tool list](#empty-tool-list) |
| Tool call says invalid tool name | namespacing | [Unknown tool](#unknown-tool-name) |
| `policy denied` | rule order or missing grant | [Policy denial](#policy-denials) |
| `state=FAILED` | circuit breaker or launch failure | [Upstream FAILED](#upstream-failed) |
| `state=DEGRADED` | crash loop in backoff | [Upstream DEGRADED](#upstream-degraded) |
| `mcp initialize handshake` | child starts but is not MCP | [Handshake failure](#initialize-handshake-failure) |
| `bwrap` errors | sandbox configuration | [Sandbox failures](#sandbox-failures) |
| `decrypt vault failed` | wrong key | [Vault errors](#vault-errors) |

## Control socket unreachable

```
error: connect to daemon (/run/user/1000/outpost/admin.sock): dial unix …: connect: no such file or directory (is `outpost serve` running?)
```

Causes, in order of likelihood:

1. The daemon is not running. `systemctl --user status outpost.service` or check the terminal.
2. The daemon is running with a different `--socket` than the CLI. Compare
   `ps -o args= -p $(pgrep -f 'outpost serve')` with `outpost status --socket …`.
3. `XDG_RUNTIME_DIR` differs between your shell and the unit. The CLI resolves
   `$XDG_RUNTIME_DIR/outpost/admin.sock`; a systemd user unit may have a different value.
4. The socket file exists but is stale from `SIGKILL`. The next daemon start removes it.

Confirm the socket exists and its permissions:

```bash
ls -l /run/user/$(id -u)/outpost/admin.sock
# srw------- 1 you you … admin.sock
```

If it is not `0600`, a different umask or filesystem is interfering; the daemon chmods it
after binding.

## 401 unauthorized

```json
{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"unauthorized: invalid or missing bearer token"}}
```

Checks:

1. Header must be exactly `Authorization: Bearer <token>`; `bearer` fails.
2. The token is the raw `op_live_…` value printed by `outpost client add`, not the hash.
3. The stored `token_hash` must be `sha256:<hex>` of that token. A hash copied from an older
   Argon2-based config never matches.
4. The config the daemon loaded must contain the client. If you edited a different file,
   `outpost client ls --config <file>` will show it but the daemon will not.
5. Changes do not need a restart; clients are read per request. But the file must parse.

Regenerate:

```bash
outpost client rm myservice && outpost client add myservice
```

## Empty tool list

`tools/list` returns `{"tools":[]}` with HTTP 200. `tools/list` never reports upstream
failures, so absence is ambiguous. Check in this order:

1. **Policy.** `outpost policy check <client> <upstream> <tool>`. An empty or misspelled
   `policy_profile` denies everything as `unknown client`.
2. **Upstream state.** `outpost upstream ls`. `STOPPED` is normal for on-demand upstreams
   until a call starts them, but a `FAILED` one will never list tools.
3. **Upstream health.** Start it and read the error:
   `outpost upstream start filesystem`.
4. **Timeout.** A slow upstream is dropped after 30 seconds with no message. A `npx` cold
   start on a slow network can exceed that.
5. **No upstreams at all.** `upstreams:` missing or misspelled (unknown keys are ignored).

Also verify the agent is calling the right endpoint; `/mcp` on the right port.

## Unknown tool name

```
invalid tool name "read_file": expected <upstream>__<tool>
```

Tools must be qualified: `filesystem__read_file`. Ask for the list rather than guessing.

Other causes:

- The upstream name contains `__`; the split at the first `__` resolves to a truncated
  upstream. Rename the upstream.
- The tool is hidden by policy, in which case you get either the policy error (for `call`) or
  no list entry.
- The upstream was renamed but the client cached the old list.

## Policy denials

```
policy denied (filesystem__write_file): matched explicit deny rule
```

Read the reason:

| Reason | Meaning |
| --- | --- |
| `unknown client "<id>"` | client ID not in config, or `policy_profile` empty |
| `policy profile "<p>" not defined` | `policies.<p>` missing |
| `matched explicit deny rule` | a deny rule matched first |
| `fell back to profile default (<v>)` | no rule matched and default is not `allow` |

Fixes:

```yaml
policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "filesystem"
        tools: ["read_*", "list_*", "write_file"]
        action: "allow"
```

Rule order matters: put deny before allow when both can match. Reload is enough; no restart.

## Upstream FAILED

```
upstream "github" is in FAILED state (run `outpost upstream restart github`)
```

`FAILED` comes from two paths:

1. **Launch failure** — bad command, missing bwrap, secret resolution error, factory error.
   `status` shows the error in `last_error` (human output does not print it; use `--json`).
2. **Circuit breaker** — repeated crashes:
   `circuit breaker tripped (N failures in 5m0s): <last error>`.

Diagnose:

```bash
outpost status --json | jq '.upstreams[] | select(.name=="github")'
```

Fix the cause, then:

```bash
outpost upstream restart github
```

A manual start clears failure history but does not fix a bad command line.

## Upstream DEGRADED

`DEGRADED` means the process exited and the supervisor is sleeping before a retry. During
that window calls fail immediately:

```
upstream "filesystem" unavailable: upstream "filesystem" unavailable (state=DEGRADED)
```

Look at `last_error` for the exit reason. Common causes:

- the command exits immediately because arguments are wrong;
- a required environment variable is missing;
- the sandbox blocks a library or data path;
- `npx` cannot reach the network with `network: false`.

Wait for the backoff (500 ms → 1 s → 2 s …) or restart manually to retry immediately.

## Upstream STOPPED but expected running

- `lifecycle.mode` is not `eager`, and nothing has called it yet. Call `tools/list` or start it.
- It was stopped manually, so `intentional` suppresses restarts. Start it again.
- It was idle-reaped after `idle_timeout`. This is normal; the next call restarts it.

## Initialize handshake failure

```
upstream "filesystem" unavailable: mcp initialize handshake: <error> (stderr: line1 | line2)
```

The child started but did not complete MCP negotiation. The stderr tail is the last ten lines
and is the best diagnostic available — there is no live stderr log.

Interpretation:

| stderr hint | Cause |
| --- | --- |
| `Cannot find module`, `ENOENT` | wrong command/args, or package not installed |
| `EACCES`, `Permission denied` | sandbox bind or executable permissions |
| `error while loading shared libraries` | missing `/usr/lib*` in `ro_binds` |
| `getaddrinfo`, `ETIMEDOUT` | `network: false` or DNS files not bound |
| `EAI_AGAIN`, proxy errors | proxy env vars stripped by `--clearenv` |

Reproduce outside Outpost to see full output:

```bash
sudo -u "$USER" env -i PATH=/usr/bin:/bin npx -y @modelcontextprotocol/server-filesystem /tmp
```

Then add the missing binds or env values. Remember that a nonexistent `ro_binds` path is
skipped silently, so a typo produces a working sandbox with a broken child.

## Sandbox failures

### `bwrap` not found

```
error: sandbox enabled but bwrap not found: exec: "bwrap": executable file not found in $PATH
```

Install bubblewrap. Outpost does not fall back to unsandboxed execution; it fails closed.

### User namespaces unavailable

`outpost doctor` reports `[FAIL] bwrap_sandbox namespace test failed`. On many distributions
unprivileged user namespaces are restricted. Options:

```bash
sudo sysctl -w kernel.unprivileged_userns_clone=1     # Debian/Ubuntu
sudo sysctl -w user.max_user_namespaces=28633        # some RHEL/Fedora setups
```

or disable sandboxing for that upstream (`sandbox.enabled: false`), accepting the loss of
isolation.

### Child starts but cannot see files

- `rw_binds` paths must exist; bwrap fails otherwise.
- `ro_binds` paths that do not exist are skipped — check spelling and architecture
  (`/lib64` vs `/lib`).
- `/home` is an empty tmpfs. Programs that write to `~/.cache` fail unless you bind a
  writable directory and set `HOME`.
- `/tmp` is a fresh tmpfs per process.

### `npx` cannot download

With `network: false`, the child has no network namespace. Either set `network: true` or
preinstall the package into a bound directory and invoke its binary directly.

## Vault errors

| Error | Cause | Fix |
| --- | --- | --- |
| `read master key: no such file or directory` | wrong `--config`, never initialized | `outpost init` or fix `secrets.master_key_path` |
| `invalid master key: expected 32-byte hex string` | truncated/corrupted key | restore from backup |
| `decrypt vault failed (wrong master key or corrupted file)` | key and vault mismatch | restore both together |
| `unresolved secret reference "secret://x" for key "K"` | name typo or deleted secret | `outpost secret ls` |
| `secret "x" not found` | `secret rm`/`get` on a missing name | list first |

If you ran `init --force`, the key was regenerated and every existing secret is unrecoverable.
Re-enter them and restart affected upstreams.

Secrets are resolved only at launch. After `secret set`, restart the upstream:

```bash
outpost upstream restart github
```

## HTTP upstream problems

### Every request fails with `upstream HTTP 4xx`

```
upstream execution error: upstream HTTP 401: {"error":"invalid token"}
```

The body is truncated to 4 KiB and included. Check the resolved header value: header
references must be the entire value or nothing. `Authorization: Bearer secret://token` is
**not** resolved; only `secret://token` is. Put the scheme in the resolved secret, or use a
static header.

### Requests work, then start failing after a while

An HTTP 404 with an existing session ID triggers one re-handshake and retry. If failures
persist, the upstream may have changed its URL or revoked the token. Restart the upstream:

```bash
outpost upstream restart remote-docs
```

### The upstream never appears to restart

Expected. The HTTP transport never reports `Done`, so crash detection and the circuit breaker
do not apply. Recovery is manual or via the session-expiry retry.

### SSE responses time out

The HTTP client has a 60-second total timeout. A server that streams slowly for longer fails.
There is no configuration for this.

## Server startup problems

| Error | Cause |
| --- | --- |
| `listen tcp 127.0.0.1:8080: bind: address already in use` | another process (or daemon) owns the port |
| `another outpost daemon is already listening on <socket>` | second daemon, same socket |
| `read config: … no such file` | `--config` points at a missing file |
| `parse config yaml: …` | syntax error or duplicate mapping key |

Two daemons can coexist only with different `--socket` **and** different `server.listen`.

## Notifications ignored

Client notifications are forwarded to healthy upstreams except `notifications/initialized`.
Upstream notifications are discarded. If your workflow depends on
`notifications/tools/list_changed` or progress notifications, it will not work.

## Unsupported MCP features

```
method not supported by gateway: resources/list
```

Only `initialize`, `ping`, `tools/list`, `tools/call` are implemented. Prompts, resources,
sampling and completions return `-32601` by design. No configuration enables them.

## Body appears truncated

Requests larger than 4 MiB are cut off and fail with a JSON parse error (`-32700`) under HTTP
200, not 413. Reduce the payload; tool arguments that large are usually a client bug.

## Getting more detail

Outpost has no debug log level. Available signals:

| Signal | How |
| --- | --- |
| per-call verdict and duration | `outpost audit tail` |
| last error per upstream | `outpost status --json` |
| child stderr tail | only inside initialize/exit errors |
| config parse failures | `outpost doctor`, `outpost reload` |
| policy decision detail | `outpost policy check --json` |

To see the child's full stderr, temporarily set `sandbox.enabled: false` and run the command
from a terminal that Outpost's stdout/stderr is attached to.

## See also

- [Error codes](../reference/errors.md) — numeric reference.
- [Supervisor](../components/supervisor.md) — state transitions.
- [Transport](../components/transport.md) — sandbox and HTTP mechanics.
- [Operations guide](operations.md) — restart and reload procedures.
