---
type: guide
title: Operations guide
description: Day-two procedures for initializing Outpost, registering clients, storing secrets, adding upstreams, running it under systemd, reloading, observing, rotating credentials and recovering from failures.
tags: [operations, systemd, deployment, rotation, reload, runbook]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-8d0ba39c37b2b73f1236a919
    resource: repo://deploy/systemd/outpost.service
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-64a58bb7e2162e625cfc122b
    resource: repo://internal/cli/doctor.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-37a23f67bbfef69e23365709
    resource: repo://internal/cli/status.go
  - id: openwiki-source-591baa1cb6983ac2a753ddbd
    resource: repo://internal/cli/upstream.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-b9ff622f0944741add023183
    resource: repo://internal/ingress/http.go
  - id: openwiki-source-0021a49ce3a7465203149f2d
    resource: repo://internal/interceptor/policy.go
  - id: openwiki-source-7156667619b20e53a03289b1
    resource: repo://internal/supervisor/supervisor.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Operations guide

This page is the runbook. It assumes a Linux host with Go installed for the build step and
Bubblewrap installed if you want sandboxed stdio upstreams.

## 1. Build and install

```bash
git clone https://github.com/ADPer0705/outpost
cd outpost
make test        # optional, ~2 s
make install     # builds and installs to ~/.local/bin/outpost
```

`make install` does not create a systemd unit; that is `make service-install`.

```bash
command -v outpost   # ~/.local/bin/outpost
outpost --version
```

## 2. Initialize

```bash
outpost init
```

Expected output:

```
Initialized Outpost:
  Config:     /home/you/.config/outpost/outpost.yaml
  Master Key: /home/you/.config/outpost/master.key (0600)
  Vault:      /home/you/.config/outpost/secrets.enc (0600)
```

What was created:

| Path | Contents |
| --- | --- |
| `~/.config/outpost/outpost.yaml` | default config with one `example-fs` upstream |
| `~/.config/outpost/master.key` | 32-byte hex AES key |
| `~/.config/outpost/secrets.enc` | empty encrypted map |
| `~/.local/share/outpost/` | data directory for `audit.jsonl` |

`init` refuses to overwrite:

```
error: config already exists at /home/you/.config/outpost/outpost.yaml (use --force to overwrite)
```

`--force` regenerates the master key and therefore destroys access to existing secrets.
Prefer editing the file.

## 3. Verify the host

```bash
outpost doctor
```

```
[OK]   bwrap_binary     /usr/bin/bwrap
[OK]   bwrap_sandbox    unprivileged PID/mount namespace functional
[OK]   config_file      /home/you/.config/outpost/outpost.yaml
[OK]   master_key       /home/you/.config/outpost/master.key (0600)
[OK]   secret_vault     0 secrets decrypted OK
```

Any `[FAIL]` makes the command exit 1. `--json` emits
`{"healthy":bool,"checks":[{"name","ok","detail"}]}`.

If `bwrap_binary` fails, install bubblewrap (`sudo apt install bubblewrap`,
`sudo dnf install bubblewrap`). If `bwrap_sandbox` fails, unprivileged user namespaces are
disabled; either enable them or set `sandbox.enabled: false` on affected upstreams.

## 4. Register a client

```bash
outpost client add opencode-local
```

```
Client "opencode-local" registered (profile: dev-standard)
Bearer Token (save now, shown once): op_live_3f9c…
```

Store the token in the client's MCP configuration immediately. Only
`sha256:<hex>` is written to the config file; the raw token cannot be recovered.

| Command | Output |
| --- | --- |
| `outpost client add NAME [--profile P]` | registers and prints the token once (default profile `dev-standard`) |
| `outpost client ls` | `NAME  profile=P` per line |
| `outpost client rm NAME` | `Revoked client "NAME"` |

There is no rotate command. Rotation is `client rm` followed by `client add` with the same
name, then updating the client's stored token. Both operations rewrite the YAML file.

## 5. Store secrets

```bash
printf 'ghp_yourtoken\n' | outpost secret set github_token
```

```
Stored secret "github_token" (reference as secret://github_token)
```

```bash
outpost secret ls
# github_token   (secret://github_token)
outpost secret rm github_token
```

The value is encrypted with AES-256-GCM into `secrets.enc`. References are resolved only at
upstream launch, so after changing a secret you must restart the affected upstream (reload
does not restart it).

## 6. Add an upstream

There is no `upstream add` command. Edit `~/.config/outpost/outpost.yaml`:

```yaml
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

  remote-docs:
    transport: streamable_http
    url: "https://mcp.example.com/mcp"
    headers:
      Authorization: "Bearer secret://remote_docs_token"
    lifecycle:
      mode: eager
```

Then make the namespace reachable by policy:

```yaml
policies:
  dev-standard:
    default: "deny"
    rules:
      - upstream: "filesystem"
        tools: ["read_*", "list_*"]
        action: "allow"
      - upstream: "remote-docs"
        tools: ["*"]
        action: "allow"
```

Validate before applying:

```bash
outpost policy check opencode-local filesystem read_file
outpost doctor
```

Apply:

```bash
outpost reload      # or: kill -HUP $(pgrep -f 'outpost serve')
```

Reload adds new upstreams in `STOPPED` state and updates policy immediately. Because
`tools/call` and `policy check` read the live config, no restart is needed for policy changes.

## 7. Run the daemon

Foreground:

```bash
outpost serve
```

```
Outpost 1.0.0 listening on http://127.0.0.1:8080 (control: /run/user/1000/outpost/admin.sock)
```

`Ctrl-C` or `SIGTERM` prints `Shutting down Outpost...` and exits cleanly.

### systemd user unit

`make service-install` installs `~/.local/bin/outpost` and
`~/.config/systemd/user/outpost.service`:

```ini
[Unit]
Description=Outpost Sandboxed MCP Proxy & Policy Firewall
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/outpost serve
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
NoNewPrivileges=no

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now outpost.service
systemctl --user status outpost.service
journalctl --user -u outpost.service -f
```

Notes:

- `NoNewPrivileges=no` is required for Bubblewrap to create user namespaces.
- The unit does not set `Environment=`, so it relies on the user manager's
  `XDG_RUNTIME_DIR`. If the socket path resolves unexpectedly, set
  `Environment=XDG_RUNTIME_DIR=%t` in an override.
- `ExecReload` sends `SIGHUP`, identical to `outpost reload`.
- `Restart=on-failure` restarts the daemon, not upstreams. Upstream restarts are internal.

### Hardening checklist

- Keep `server.listen` on `127.0.0.1`.
- Keep `~/.config/outpost` at `0700` and both key files at `0600`.
- Run as a dedicated user if other users share the host; the control socket is the trust
  boundary.
- Prefer `network: false` for upstreams whose packages are preinstalled.
- Bind only the data directories an upstream needs.
- Give every client a named profile; never use `default: allow` for an agent you do not fully
  trust.

## 8. Observe

```bash
outpost status
```

```
Outpost 1.0.0  (PID 48211, uptime 1734s)
Ingress: http://127.0.0.1:8080
Socket:  /run/user/1000/outpost/admin.sock

  filesystem         stdio            state=HEALTHY      tools=11 restarts=0
  remote-docs        streamable_http  state=HEALTHY      tools=4 restarts=0
```

```bash
outpost upstream ls
outpost audit tail --lines 50
outpost audit tail --follow
```

Audit line format:

```
16:22:41.193  ALLOW  [opencode-local]  filesystem__read_file              (12ms)
16:23:02.004  DENY   [opencode-local]  filesystem__write_file             (0ms)  matched explicit deny rule
```

`--json` emits one JSON object per line. See
[Audit and telemetry](../components/audit-and-telemetry.md) for fields.

There is no metrics endpoint. Uptime, PIDs and tool counts come from the control socket.

## 9. Restart and recover upstreams

```bash
outpost upstream restart filesystem
outpost upstream stop filesystem
outpost upstream start filesystem
```

Use restart when:

- status shows `FAILED` (circuit breaker tripped);
- you changed `command`, `args`, `env` or `sandbox` for a running upstream;
- you rotated a secret referenced by that upstream.

A manual start on a `FAILED` upstream clears failure history. A manual stop sets the
intentional flag so the exit watcher will not resurrect it.

## 10. Reload versus restart

| Change | `outpost reload` | restart daemon |
| --- | --- | --- |
| policy rules | yes | no |
| add/remove client | yes | no |
| change/add/remove upstream definition | config updated; running process unchanged | or restart that upstream |
| change upstream env/command/args/sandbox | no | restart that upstream |
| change secret value | no | restart that upstream |
| change `server.listen` | no | yes |
| change `audit_log` path | no | yes |
| change master key or vault path | no | yes |

## 11. Backup and rotation

Back up three files together; the vault is useless without its key:

```bash
tar -C ~/.config/outpost -czf outpost-backup.tgz outpost.yaml master.key secrets.enc
chmod 600 outpost-backup.tgz
```

Rotation procedures:

| Credential | Procedure |
| --- | --- |
| client bearer token | `client rm NAME`, `client add NAME`, update client config |
| upstream secret | `secret set NAME`, then `upstream restart UPSTREAM` |
| master key | not supported; `init --force` plus re-entering every secret |
| host TLS certificate | not applicable; Outpost serves plain HTTP |

## 12. Log maintenance

The audit file is opened once at startup with `O_APPEND` and never reopened.

Safe:

```bash
: > ~/.local/share/outpost/audit.jsonl      # truncate in place
```

Not safe without a restart:

```bash
mv audit.jsonl audit.jsonl.1                # the daemon keeps writing to the old inode
```

If you must rotate by rename, restart the daemon afterward so it recreates the file. The
in-memory ring still holds the last 100 events, so `outpost audit tail` continues to work
across a truncation.

## 13. Stop cleanly

```bash
systemctl --user stop outpost.service
# or
kill -TERM $(pgrep -f 'outpost serve')
```

Shutdown stops all upstreams, drains HTTP for up to 5 seconds, flushes the audit queue,
closes subscribers and removes the socket file. See
[Runtime model](../architecture/runtime-model.md#shutdown-ordering).

## See also

- [Quickstart](../quickstart.md) — shortest working path.
- [Troubleshooting](troubleshooting.md) — when a procedure fails.
- [CLI reference](../reference/cli.md) — exact flags and output.
- [Control plane](../components/control-plane.md) — the API behind these commands.
