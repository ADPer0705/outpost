# Operations

This guide covers running Outpost, reading its health and logs, refreshing
registries, and shutting it down cleanly.

## Running

### HTTP mode

```sh
outpost serve --config /etc/outpost/config.yaml
```

Outpost starts its detector worker itself. Build it with `make detector` and
install the model artifacts once with `outpost models pull` (see
[security.md](security.md)). Outpost exits if the worker or the artifacts are
missing or the startup probe fails.

The default endpoint is `http://127.0.0.1:8090/mcp`, with `/health`, `/metrics`
and `/events` on the same listener. Logs go to stdout; when
`logging.file` is set, the same records are appended there.

Outpost binds to loopback by default. If it must listen on another interface,
put it behind a reverse proxy that provides TLS and, if needed, access control
for `/health`, `/metrics` and `/events`. Outpost does not terminate TLS.

### Stdio mode

```sh
outpost serve --config /etc/outpost/config.yaml --stdio
```

The agent launches Outpost as its MCP command. stdout carries protocol frames;
logs go to stderr. Do not add wrapper scripts that print to stdout.

### Startup behavior

Before starting the detector, Outpost validates OAuth token paths and resolves
every static credential used by an enabled server. A missing environment
variable or unreadable file is a startup error. A missing or expired OAuth
token is not: the upstream starts degraded until you run `outpost auth login`
and reconnect or restart. `serve` never prompts or opens a browser.

If any enabled stdio server has the sandbox enforced, startup also runs the
Bubblewrap preflight described below. A missing or too-old `bwrap`, unavailable
user namespaces, a failed sandbox probe or an invalid path grant aborts startup;
Outpost does not fall back to an unsandboxed process. Servers with
`sandbox.mode: off` log a warning and remain visible as disabled in health.

Outpost then starts its mandatory prompt-injection detector worker. If the
configured model artifacts are missing, the worker cannot start, or its probe
does not report exactly `SAFE` and `INJECTION`, startup fails with `mandatory
prompt-injection detector unavailable`. There is no unprotected mode.

After the probe succeeds, Outpost starts enabled upstreams and waits up to five
seconds for all of them to become ready. It evaluates the raw capability
inventory against each server's baseline, scans the trusted metadata, publishes
the registry and starts accepting agents. If an upstream is unavailable,
Outpost logs a warning and starts anyway; the built-in discovery tools remain
available and the upstream is shown as `degraded` or `stopped` in health.

A failure during initial feature discovery is handled like a failed connection:
the session is closed, the upstream is marked `degraded`, and the supervisor
retries according to the configured restart policy. Outpost never publishes an
upstream as `ready` before its initial discovery has succeeded.

This startup barrier exists so the first `tools/list` does not silently omit
upstream features. It is bounded, not a guarantee that a broken upstream will
be fixed.

Authorization is active before the first request. If `authorization` is absent,
the global default is `deny`: agents still see `outpost_list_servers` and
`outpost_server_info`, but no upstream capabilities. A newly added agent also
has no upstream capabilities until an allow rule matches it. Outpost logs a warning when
the global default is explicitly `allow`.

### Shutdown

SIGINT and SIGTERM cancel the run context. Outpost stops the HTTP server
(graceful shutdown with a five-second budget), stops upstream supervisors,
closes upstream sessions and waits for child processes, then closes the audit
and log files. On Unix, configured stdio children are terminated as a process
group so grandchildren do not leak.

## Sandbox operations

Check the host once before first run, after a kernel or Bubblewrap upgrade, and
whenever startup reports a sandbox preflight failure:

```sh
outpost sandbox check
outpost sandbox check --json
```

The command checks Bubblewrap (`>= 0.6.1`), unprivileged user namespaces,
seccomp, the Landlock ABI and runs a real probe through the same wrapper used
for stdio servers. Use `OUTPOST_BWRAP=/absolute/path/to/bwrap` when the binary
is not on `PATH`. If the probe fails, fix the host (install Bubblewrap, enable
user namespaces, adjust an AppArmor restriction) rather than disabling the
sandbox.

Each stdio server gets a private workspace at
`<config-dir>/sandboxes/<server>` unless `dir` is configured. The workspace
persists across restarts and contains `.cache`, `.config`, `.local/share`,
`.local/state` and `.run`; it is mounted at `/home/sandbox`. Back it up or remove
it as appropriate for the server. Host paths needed by the server must be
declared with `sandbox.read` or `sandbox.write`; there is no implicit access to
the host working directory, `$HOME` or `/tmp`.

`/health` reports the aggregate sandbox state in
`security.sandbox` and per-upstream effective values in `sandboxMode` and
`sandboxNetwork` for stdio servers:

```json
"security": {
  "sandbox": {
    "status": "ok",
    "backend": "bubblewrap",
    "version": "0.12.0",
    "landlockABI": 6,
    "enforced": 2,
    "disabled": 0
  }
}
```

`status` is `ok` when at least one stdio server is enforced and preflight
succeeded, `disabled` when all enabled stdio servers opted out, `degraded` if
enforcement is expected but no probe result is available, and `not_configured`
when there are no enabled stdio servers. A non-zero `disabled` count alongside
`ok` means a mixed policy; `outpost status` prints the same information in its
security summary and table. The server log also emits a warning for each
explicit opt-out and for `network: host`.

Migration from `0.3.0`: the sandbox defaults to `enforce`, so configs with stdio
servers that do not mention `sandbox` will now require Bubblewrap. Run `outpost
sandbox check` first. If a stdio server cannot run under the default policy, add
narrow grants or set `network: host`; use `sandbox.mode: off` only as an
explicit, health-visible compatibility escape hatch. `npx`/`uvx` downloads do not
work with the default `network: none`; preinstall the package or opt into host
networking for that server.

## Health and status

```sh
curl http://127.0.0.1:8090/health
outpost status
outpost status --endpoint http://127.0.0.1:8090
```

`/health` always returns HTTP 200. Inspect the `status` field:

| Status | Meaning |
| --- | --- |
| `ok` | Security is healthy and there is no enabled upstream, or every enabled upstream is ready |
| `starting` | Security is still starting, or at least one enabled upstream is connecting and none is degraded/stopped |
| `degraded` | Security or capability integrity is degraded, or at least one enabled upstream is not ready |

Security and capability degradation take precedence over upstream readiness.
The response contains:

```json
"security": {
  "status": "ok",
  "prompt_injection": {
    "status": "ok",
    "detector": "onnx",
    "model": "...",
    "revision": "...",
    "labels": ["INJECTION", "SAFE"],
    "checked_at": "..."
  },
  "ocr": {"status": "disabled", "enabled": false},
  "sandbox": {
    "status": "ok",
    "backend": "bubblewrap",
    "version": "0.12.0",
    "landlockABI": 6,
    "enforced": 2,
    "disabled": 0
  }
}
```

`outpost status` prints a one-line security summary in addition to the upstream
table. Detector or OCR diagnostics appear in the health response's `error`
fields; they are sanitized and never include flagged content.

The response includes total/configured, enabled, disabled and ready counts, and
per-upstream status, transport, discovered feature counts, restart count and
the last connection/refresh error. Stdio upstreams also carry `sandboxMode` and
`sandboxNetwork`. Ready upstreams also include capability status, mode,
pending/removed counts and any capability error. Disabled upstreams do not
affect the aggregate status.

Feature counts in `/health` are the **discovered** lists. Features that were
skipped during registration (invalid names, collisions, invalid schemas,
malformed templates) are still counted here. `outpost_list_servers` and
`outpost_server_info` report the **exposed** view. Features hidden by capability
integrity or authorization are still counted as discovered, so use the
capability fields to see what was quarantined. Capability integrity state is
server-level metadata: it is included in the discovery tools only when the
caller has a `server` grant.

## Authorization operations

Authorization is always active. There is no disabled mode and no implicit
"all upstream capabilities" for a new agent. To grant access, add an entry under
`authorization.agents` for each verified agent name:

```yaml
authorization:
  default: deny
  agents:
    desktop:
      allow:
        - server: filesystem
          kinds: [tool, prompt, resource, template]
        - server: outpost
          kinds: [tool]
          names: [outpost_refresh]
```

Use `authorization.stdio` for `serve --stdio` and `authorization.anonymous` for
unauthenticated HTTP when no agents are configured. Both default to deny. A
verified token that does not map to a configured agent gets an empty view and
cannot use upstream capabilities.

Policy names match exposed names: `server__tool`, `server__prompt`, and
`outpost://server/...` resource URIs. `server: "*"` covers upstream servers but
not the built-in `outpost` tools. A deny overrides every matching allow, so a
broad role can be narrowed per agent. See
[configuration.md](configuration.md#authorization) for the full schema and
precedence.

To verify the effective surface, connect as each agent and check:

- `tools/list`, `prompts/list`, `resources/list` and
  `resources/templates/list` contain only allowed items;
- `outpost_list_servers` shows only servers with a visible capability or a
  `server` grant;
- a denied call returns a generic unknown result (`outpost: unknown tool`,
  `unknown prompt`, `unknown resource`, or
  `outpost: unknown completion reference`);
- `outpost_refresh` is absent unless a rule or the compatibility default grants
  it.

Restart Outpost after changing authorization. The policy is compiled at
startup. Removing an agent deletes its authorization entry; rotating its token does not
change its rules. Removing a server deletes authorization rules that name that
server; wildcard rules and built-in rules are kept.

## Capability integrity operations

Outpost records a per-server baseline of tool, prompt, resource, resource
template and server-instruction definitions. The default configuration
(`mode: enforce`, `initial_trust: tofu`) trusts the first successful discovery
and quarantines later additions or material changes until you approve them.

### Files

```
<config-dir>/capabilities/<server>.json          # trusted baseline
<config-dir>/capabilities/<server>.pending.json  # pending report from serve
```

Both are written atomically with mode `0600` in a directory created `0700`.
Outpost rejects group/other-readable files, symlinked files and group/world-
writable directories. The baseline contains raw upstream definitions (which may
include upstream-controlled text), not credentials. Back it up with the config
if you need to preserve trust across hosts; do not edit it by hand unless you
are deliberately re-establishing trust.

### First run and review

After the first successful discovery:

```sh
outpost capability status
outpost capability status github
outpost capability list github
```

The status table shows `BASELINE`, `PENDING`, `REMOVED`, `STATUS` and `ERROR`.
`PENDING` counts additions and changes; `REMOVED` is separate. A new server has
no baseline (`BASELINE` is `-`) until the first evaluation. With
`initial_trust: manual`, initial items are pending and hidden in enforce mode
until approved.

When an upstream changes:

```sh
outpost capability diff github
outpost capability approve github --item tool:create_issue
# or approve every pending addition/change:
outpost capability approve github --all
```

`diff` prints old and new definitions. Output escapes terminal control
characters and truncates each definition at 8 KiB. Approval recomputes and
verifies the definition hash before updating the baseline. It requires exactly
one of `--all` or `--item KIND:KEY`; kinds are `tool`, `prompt`, `resource`,
`template` and `server` (the only server key is `instructions`). Keys may
contain colons after the kind separator.

Removed items remain in the baseline and in the pending report; `approve` never
forgets them. This prevents a remove-and-readd sequence from resetting trust. A
re-added identical definition is trusted; a changed one is pending again. There
is no forget command yet.

The running proxy reads a changed baseline on its next refresh: a list-change
notification, the five-minute periodic refresh, `outpost_refresh`, or restart.
There is no live admin socket. If approval races with a refresh, run
`outpost_refresh` again and check `capability status`.

### Enforcement and health

With `mode: enforce`:

- unchanged items are exposed;
- additions and changes are hidden per item and appear in the pending report;
- changed server instructions are hidden;
- a kind whose list call failed is hidden, and its baseline items are not
  reported as removed;
- an unreadable/corrupt baseline, duplicate identity or definition encoding
  failure hides that server's capabilities and sets `capabilityStatus: error`;
- pending changes and errors degrade aggregate health, so `outpost status`
  shows `degraded`.

`mode: observe` is diagnostic: it exposes all complete definitions while
recording pending changes, logs, metrics and events. It still fails closed on
storage/encoding errors and still hides incomplete kinds. Do not leave it
enabled as a substitute for review.

Health fields for a ready server:

```json
{
  "name": "github",
  "status": "ready",
  "capabilityStatus": "pending",
  "capabilityMode": "enforce",
  "capabilityPending": 1,
  "capabilityRemoved": 0
}
```

`capabilityError` appears for errors. `outpost status` includes the capability
status and pending count. `outpost_list_servers` and `outpost_server_info`
include the same state for agents with a `server` grant. Pending definitions are
never returned by those tools.

### Change diagnostics

- A definition hash detects protocol-level additions, removals and material
  metadata changes. It cannot detect an unchanged definition whose runtime
  behavior changed. Use sandboxing, egress controls and independent server
  monitoring where that risk matters.
- Under `initial_trust: tofu`, a malicious server at first contact is trusted.
  Use `initial_trust: manual` for untrusted upstreams.
- Deleting a baseline and restarting treats the next inventory as first contact.
  Do not use deletion as a routine trust reset.
- A corrupted pending report affects CLI review but does not weaken the trusted
  baseline; the next refresh rewrites it from current observations.

## Logs and audit trail

Structured process logs are controlled by `logging.level`, `logging.format` and
`logging.file`. In HTTP mode they go to stdout; in stdio mode they go to stderr.

The audit trail is separate and append-only JSONL. Read it with:

```sh
outpost logs
outpost logs --lines 100
outpost logs --follow
```

`outpost logs` resolves the same config path as other commands and reads
`logging.audit_file`, or `audit.jsonl` beside the config when unset. A missing
audit file produces a clear "no audit trail yet" error. `--follow` and
`--lines` cannot be combined. Ctrl-C while following exits successfully.

Audit records contain request metadata, not full arguments or result payloads:

- agent and client identity, when available
- upstream server and method/tool
- direction (`client->proxy`, `upstream->proxy`, `proxy->client`)
- duration, outcome and error text
- negotiated protocol version and session ID, when available
- a `security` object with the decision/action, policy, category, labels, score,
  location, finding count and SHA-256 of the flagged chunk (never the content)
- a `capability` object for additions, changes, removals and inventory errors,
  with kind, change, mode, status and old/new hashes (never definitions)
- an `authorization` object for denied capability calls, with decision, policy
  source, capability kind, server and escaped item (never arguments or content)

Error strings are inspected before being written. A result or upstream error
that fails inspection is replaced with a generic policy error.

There is no built-in rotation for audit or structured logs. Use logrotate or
another external mechanism if files grow.

## Metrics and events

Prometheus text is available at `/metrics` when `metrics.enabled` is true:

```sh
curl -s http://127.0.0.1:8090/metrics
```

Metrics are process-local and reset when Outpost restarts. Labels include the
upstream server, method, status and (for tool calls) tool name. Security
metrics include `outpost_security_detector_up`, `outpost_security_scans_total`,
`outpost_security_blocks_total`, `outpost_security_findings_total`,
`outpost_security_metadata_scans_total` and
`outpost_security_scan_duration_seconds`. The metadata counter increments for
every inspected metadata item, including allowed items, and carries an
`outcome` label (`allow`, `sanitize` or `quarantine`). Capability metrics are
`outpost_capability_pending`, `outpost_capability_removed`,
`outpost_capability_error`, `outpost_capability_changes_total` and
`outpost_authorization_decisions_total`. Authorization labels include the
agent, agent kind, capability kind, server, result and policy source.

The operator event stream is at `/events`:

```sh
curl -N http://127.0.0.1:8090/events
```

It is best-effort SSE. Slow subscribers drop events rather than applying
backpressure to the proxy. Event kinds are `upstream.state`, `tool.call`,
`registry.refresh`, `security.finding`, `capability.change` and
`authorization.decision`. Security events
identify the phase (`request`, `result` or `metadata`), action, category,
location, detector, label, score and content hash; they never contain flagged
text. Metadata item names are hashed when the item is quarantined. Capability
events carry server, kind, item hash, change, old/new hashes, mode, pending and
status, never definitions. Authorization events carry the agent, agent kind,
method, capability kind, server, escaped item, decision and policy source.

## Security operations

### Detector lifecycle

The detector is a supervised child process of Outpost; there is nothing to
start separately. Outpost starts it, probes it at startup and every 30 seconds,
and restarts it if it exits. A failed probe marks the detector degraded, sets
`outpost_security_detector_up` to `0`, and makes content scans fail closed. A
successful scan or probe restores health; the gauge updates at the next probe.

If the worker exits unexpectedly, scans fail closed until a probe or scan
succeeds and the supervisor restarts it. There is no manual reset. A worker
binary that cannot be found or started is a startup error.

### Model and worker pinning

Model artifacts are pinned in Outpost's compiled manifest: repository revision,
SHA-256 and exact size of every file. `outpost models pull` verifies each file
before installing it, and Outpost resolves the configured `model` and
`variant` from that manifest at startup. No runtime path downloads or swaps a
model silently.

The worker binary is located through `OUTPOST_DETECTOR_PATH`, next to the
`outpost` executable, or `bin/outpost-detector`. Keep it on local disk with the
rest of the installation. It is statically linked against ONNX Runtime and has
no additional shared libraries to carry. A custom `model_dir` bypasses the
cache and the manifest download, so it is the operator's responsibility to pin
those files.

### OCR

OCR is disabled by default. Enable it only if image content is expected and
Tesseract is installed:

```yaml
security:
  ocr:
    enabled: true
    command: tesseract
    languages: eng
    timeout: 20s
```

If OCR is enabled but the command is missing, startup fails. If OCR fails at
runtime, OCR health becomes `degraded`, affected images are blocked, and a later
successful extraction restores readiness. Images are always blocked while OCR
is disabled. Audio, video and other binary types are always blocked.

### Failure response

- Detector down: requests and results fail closed; metadata is quarantined.
  Check `/health`, `outpost_security_detector_up` and Outpost logs.
- Detector slow: requests may fail closed when the configured timeout is
  exceeded. Keep the detector on local hardware and watch the scan-duration
  histogram.
- OCR down: images are blocked; text traffic continues.
- False positive: the model-card threshold is fixed and cannot be tuned at
  runtime. Review the audit/event hash and the upstream content, then decide
  whether to change the upstream or accept the blocked content.

## Upstream credentials and OAuth

### Static credentials

```sh
outpost credential add github --env GITHUB_MCP_TOKEN
outpost credential add internal --file /run/secrets/outpost-internal-token
outpost credential list
outpost credential remove github
```

`credential list` shows the source and whether it is currently available; it
never prints the secret. A missing credential for an enabled server is a startup
error. `credential remove` refuses to leave a server reference dangling.

File-backed values are re-read for each connection, so rotate the file and
force a reconnect (or restart Outpost). Environment-backed values are read from
the Outpost process; restart Outpost after changing one. For stdio children,
Outpost strips every declared env-backed credential variable from the inherited
environment and injects only the variables that server references.

### OAuth servers

```sh
outpost auth login linear
outpost auth login --no-browser --timeout 10m linear
outpost auth status
outpost auth status linear
outpost auth logout linear
```

`auth login` performs discovery, PKCE, optional dynamic client registration,
issuer validation and the authorization-code exchange, then writes a per-server
token file. It prints the authorization URL and a headless hint. The default
token path is `oauth/<server>.json` beside the config; use `auth.token_file` to
override it. `auth status` reports `logged in`, `refreshable`, `expired`,
`resource mismatch` or `client mismatch` without printing tokens. `auth logout`
removes the token file but does not edit the server configuration. Removing a
server with `server remove` likewise leaves its token file in place; run
`auth logout SERVER` first if the token should be deleted.

`serve` uses a non-interactive runtime handler. It never prompts, opens a
browser, or runs a local authorization server. Missing, expired-without-refresh
or mismatched tokens leave that upstream degraded. After a successful login,
reconnect the upstream or restart Outpost; the runtime handler loads the token
when it builds a connection. Access-token refresh and refresh-token rotation
then happen automatically. A refresh save failure is logged but does not discard
the usable in-memory token.

### Headless login

On a machine without a browser:

1. Run `outpost auth login --no-browser SERVER` and copy the printed loopback
   URL.
2. Open the URL in a browser on a machine that can reach the authorization
   server.
3. Make the browser's callback reach the Outpost host. Forward the callback port
   over SSH, for example:

   ```sh
   ssh -L 127.0.0.1:PORT:127.0.0.1:PORT user@outpost-host
   ```

   Then open the authorization URL locally. The callback goes through the
   tunnel to the waiting `auth login` process.
4. Alternatively, run login on a browser-capable machine with the same
   `auth` configuration and copy the resulting token file to the Outpost host
   with mode `0600`. The token file is a secret.

The authorization server must redirect to a loopback address. Outpost rejects a
non-loopback `redirect_url`. For a pre-registered client, register the loopback
callback (or a fixed loopback port) with the authorization server.

### Credential files and permissions

OAuth token files are written atomically with mode `0600`; their directory is
created `0700`. On Unix, Outpost rejects token files readable by group or others
and refuses to write through a group- or world-writable token directory. Token
files are not encrypted. Include them in host backup and access reviews as
secrets. Static credential files are operator-managed; use `0600` and a
dedicated account.

## Refresh and reconnection

Upstream list-change notifications trigger an immediate refresh. A five-minute
periodic refresh is a fallback for servers that do not send them.

Agents and operators can force a refresh with the built-in tool:

```json
{"name": "outpost_refresh", "arguments": {"server": "filesystem"}}
```

`outpost_refresh` is available only when the caller's policy grants it; it is
not installed on a default-deny view. Omit `server` to refresh all
ready servers visible to the caller. A named refresh can target a visible server
that is not ready and may fail. The call waits for discovery to complete and
returns `{"refreshed":"filesystem"}`, `{"refreshed":"visible servers"}` or
`{"refreshed":"no visible servers"}`. Unknown or hidden servers return a tool
error; a named refresh of a visible server that is not ready is attempted and
may return `outpost: refresh failed`.

A failed refresh preserves the last successful lists and records the error in
health/discovery output. Check `error` and retry when the upstream is healthy.

Reconnects use exponential backoff from one to 30 seconds. `restart: never`
stops after the first failure, `always` retries even after a clean child exit,
and `on-failure` (the default) retries only after an unclean exit.

## Agent token management

```sh
outpost agent add desktop
outpost agent list
outpost agent rotate desktop
outpost agent remove desktop
```

The token is printed only when it is created or rotated. Store it in the
agent's credential store. Restart Outpost after changing the agent list or
rotating a token so the verifier reloads the configuration.

If no agents remain configured, the HTTP MCP endpoint becomes unauthenticated
and uses the `anonymous` authorization principal, which is denied by default.
Check this deliberately before exposing the listener. Removing an agent removes
its authorization entry; rotating a token preserves its rules.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Agent gets HTTP 401 | Token was copied correctly; agent is still configured; token has not been rotated; use `Authorization: Bearer <token>` |
| Agent lists only built-ins | The agent has no matching authorization rule (default deny); check `authorization.agents` and restart. Also check upstream status in `/health` |
| Agent does not see a tool that exists upstream | Policy excludes the exposed name; inspect `authorization`, capability status and `outpost_server_info`. Denied names look like unknown names |
| `outpost_refresh` is missing | Grant it explicitly: `server: outpost`, `kinds: [tool]`, `names: [outpost_refresh]` |
| `outpost_refresh` refreshes fewer servers than expected | A no-argument refresh only includes ready servers visible to the caller; grant the `server` kind or a capability for the others, or name a not-ready server to attempt recovery |
| `outpost status` cannot connect | Outpost is running in HTTP mode and `--endpoint`/`listen.http` point at the right host and port; health is unauthenticated |
| Startup fails with `sandbox preflight` | Run `outpost sandbox check`; install Bubblewrap `>= 0.6.1`, enable unprivileged user namespaces, or set `OUTPOST_BWRAP` to the correct binary |
| `outpost must run as an unprivileged user` | Run Outpost as a dedicated non-root account; do not use `sandbox.mode: off` merely to bypass this check |
| `bwrap: setting up uid map: Permission denied` | Unprivileged user namespaces are blocked (for example by an AppArmor restriction); fix the host policy or explicitly set `sandbox.mode: off` after accepting the risk |
| `memory_mb and processes require systemd-run and cgroup v2` | Enable the systemd user manager and delegated cgroup v2 memory/pids controllers, or remove `memory_mb`/`processes`; `outpost sandbox check` shows whether the cgroup path is available |
| A server filling `/tmp` fails with `No space left on device` | Expected: `/tmp`, `/var/tmp` and `/dev/shm` are size-capped by `limits.tmpfs_mb`/`limits.shm_mb`; raise the limits or use the workspace for large files |
| A sandboxed server cannot find its command or libraries | The command must be under a system runtime prefix (`/usr`, `/opt`, `/snap`, or a project `dir`); home-installed commands need an explicit `sandbox.read` grant; relative commands resolve against `dir` |
| A sandboxed server cannot see project files | Add absolute `sandbox.read`/`sandbox.write` grants; the host working directory and `$HOME` are not inherited; `dir` is writable when configured |
| `npx`/`uvx` fails to download inside the sandbox | Default `network: none`; preinstall the package or set `sandbox.network: host` for that server |
| Server works with sandbox off but fails enabled | Check stderr for `outpost sandbox:`; run `sandbox check`; inspect whether it needs another path, a writable `dir`, host DNS, or more `open_files`/`memory_mb` |
| `security.sandbox.status` is `disabled` | Every enabled stdio server has `sandbox.mode: off`; expected only when explicitly opted out |
| A different server works but one fails | Sandbox policies are per-server; compare `sandbox` blocks and path grants |
| stdio client fails to initialize | Logs must be on stderr; no wrapper prints to stdout; the configured upstream command is executable |
| Upstream repeatedly restarts | Inspect the `error` field and structured logs; verify command, URL, headers and environment; check timeout |
| Startup says a credential is missing | Declare it with `credential add` or fix the environment/file source; `credential list` shows whether the source is available; only enabled servers are checked |
| OAuth upstream is degraded with an authorization hint | Run `outpost auth login NAME`, then reconnect or restart; check `auth status` for resource/client mismatch or expiry |
| `auth status` says resource mismatch | The token was issued for a different server URL; run `auth login` again or restore the configured URL |
| `auth status` says client mismatch | The token belongs to a different pre-registered client ID; reauthorize with the current config |
| Token file permission error | `chmod 600` the token file; ensure its directory is not group/world writable; Outpost never prints token contents |
| Headless login callback never arrives | Use `--no-browser`, forward the printed loopback port over SSH, ensure the browser can reach the authorization server, or copy a token file from a browser-capable machine |
| Resource read returns unknown resource | Resource must be in the discovered list; use `outpost_server_info` for the exact exposed URI; templates need a matching concrete URI |
| Audit file is empty | Requests must reach the proxy; audit path is beside the config unless `logging.audit_file` is set; check file permissions |
| Startup says detector unavailable | Model artifacts installed for the configured `model`/`variant` (`outpost models pull`); worker binary present (`make detector`, `OUTPOST_DETECTOR_PATH`); `security.prompt_injection` in `/health` for the probe error |
| Everything is blocked after the detector worker exits | Outpost fails closed until a restart/probe succeeds; check `outpost_security_detector_up` and `/health.security.prompt_injection` |
| Images are blocked | OCR is disabled, the command failed, or the image content was flagged; check `security.ocr` health and Outpost logs |
| Tool disappears after an upstream change | Its name/URI/schema may contain flagged structural metadata and was quarantined; inspect security metadata events and logs |
| A tool exists upstream but is missing for agents | `outpost capability status` and `outpost capability diff SERVER`; approve the addition/change, then refresh |
| `capability status` shows `error` | Check baseline permissions (`0600` file in a `0700` directory), symlinks, corruption and logs; a baseline that disappears after first use fails closed until restart |
| A new server exposes no upstream features | With `initial_trust: manual`, review and approve initial capabilities; with `tofu`, check for duplicate identities or an incomplete list error |
| Capability changes were approved but agents do not see them | A running proxy applies them on the next refresh; call `outpost_refresh` or restart and re-check `capability status` |
| `capability diff` shows removed items forever | This is deliberate: removals stay in the baseline and pending report; there is no forget command yet |
| A benign result was blocked | The fixed classifier threshold flagged it; inspect the security event hash/path and the upstream content, then change the upstream content or accept the block |
