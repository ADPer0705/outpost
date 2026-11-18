---
type: component
title: Upstream transports
description: The UpstreamTransport contract and its two implementations, stdio with Bubblewrap sandboxing and newline-delimited framing, and Streamable HTTP with session IDs and SSE parsing.
tags: [transport, stdio, http, sse, bubblewrap, sandbox, framing]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-b055190e9812aca4e5c98ca8
    resource: repo://internal/multiplexer/multiplexer.go
  - id: openwiki-source-d188bfa473f4942a6435c205
    resource: repo://internal/transport/factory.go
  - id: openwiki-source-1dca73cf8a97dfdf27dd85c2
    resource: repo://internal/transport/http.go
  - id: openwiki-source-350759265f86b0737c9660b8
    resource: repo://internal/transport/stdio.go
  - id: openwiki-source-df69800cf56b071a474dd33b
    resource: repo://internal/transport/transport.go
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Upstream transports

A transport moves opaque JSON-RPC frames between Outpost and one upstream. Everything above
it deals in `core.JSONRPCMessage`; everything below deals in bytes and processes.

## Interface

```go
type UpstreamTransport interface {
    Start(ctx context.Context) error
    Send(ctx context.Context, msg json.RawMessage) error
    Receive() <-chan json.RawMessage
    Done() <-chan error
    PID() int
    Close() error
}
```

| Method | Contract |
| --- | --- |
| `Start` | idempotence is not required; called once per launch |
| `Send` | must be safe for concurrent callers, or internally serialized |
| `Receive` | returns the same channel for the lifetime of the transport |
| `Done` | delivers process exit information to the supervisor |
| `PID` | 0 when there is no OS process |
| `Close` | releases resources; must not block indefinitely |

`Done()` is the supervisor's only crash signal. A transport that never writes to it can never
trigger a restart.

## Selection

```go
switch cfg.Transport {
case "stdio":            return NewStdioTransport(...)
case "streamable_http":  return NewStreamableHTTPTransport(...)
default:                 return nil, fmt.Errorf("unsupported transport %q for upstream %q", ...)
}
```

The strings are exact. `http`, `HTTP`, `sse` and `streamable-http` all fail with
`unsupported transport "<value>" for upstream "<name>"`. The transport is not inferred from
the presence of `command` or `url`, despite README examples.

## stdio transport

### Startup

1. Empty `command` → `stdio upstream requires non-empty command`.
2. If `sandbox.enabled`, look up `bwrap` in `PATH`; missing → 
   `sandbox enabled but bwrap not found: <err>`. There is no automatic fallback.
3. Build either a bwrap command line or a direct `exec.CommandContext`.
4. Create stdin, stdout and stderr pipes.
5. `cmd.Start()`.
6. Start stdout reader, stderr reader and process waiter goroutines.

Without sandboxing, the child inherits the full daemon environment via `os.Environ()` and
then receives resolved secrets appended. Duplicate keys are resolved by `exec` in favor of
the later value.

### Bubblewrap command line

The exact argument order:

```
bwrap
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --tmpfs /home
  [--ro-bind P P ...]        # each ro_binds entry that exists on the host
  [--bind P P ...]           # each rw_binds entry, must exist
  --clearenv
  --setenv KEY VALUE ...     # sorted; defaults first, resolved env overrides
  --unshare-pid
  --unshare-ipc
  --unshare-uts
  --die-with-parent
  --cap-drop ALL
  [--unshare-net]            # when sandbox.network is false
  -- COMMAND ARG...
```

Behavior worth knowing:

- `ro_binds` entries that do not exist are **silently skipped**. A typo in `/usr/lib64` on a
  system that uses `/lib64` therefore produces a child that cannot load libraries, without a
  configuration error.
- `rw_binds` entries are **not** checked. A missing path makes bwrap fail at startup.
- Paths go through `config.ExpandPath`, so `~/` and `$VAR` work.
- The environment is wiped. Only `PATH`
  (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), `HOME=/tmp`,
  `LANG=C.UTF-8`, plus configured env survive. `TZ`, `SSL_CERT_FILE` and proxy variables are
  gone unless re-declared.
- `/home` is an empty tmpfs and `/tmp` is an empty tmpfs, so a child expecting a writable
  cache directory must be given an explicit `rw_binds` entry.
- `--unshare-net` is omitted when `network: true`, which is required for `npx`/`uvx` to
  download packages.
- There is no seccomp filter, no Landlock ruleset and no capability allowlist beyond
  `--cap-drop ALL`. Isolation comes from namespaces and bind mounts.
- Resolved secrets appear as `--setenv KEY VALUE` arguments, visible in
  `/proc/<pid>/cmdline`. See [Secrets vault](secrets-vault.md#sandboxed-secrets-are-visible-in-the-process-list).

### Framing

The MCP stdio convention is one JSON object per line.

Reader:

```go
scanner := bufio.NewScanner(r)
scanner.Buffer(make([]byte, 64*1024), maxJSONRPCFrameSize)
for scanner.Scan() {
    line := strings.TrimSpace(scanner.Text())
    if line == "" { continue }
    if !json.Valid(raw) { appendStderr("non-json stdout line: " + line); continue }
    recvCh <- raw
}
```

| Property | Value |
| --- | --- |
| Initial buffer | 64 KiB |
| Maximum frame | 10 MiB |
| Separator | `\n` |
| Windows CRLF | tolerated by `TrimSpace` |
| Pretty-printed multi-line JSON | **not** supported; each line is parsed alone |
| Non-JSON stdout | dropped, appended to the stderr tail buffer |
| Channel capacity | 64 frames |

A frame larger than 10 MiB terminates the scanner (`token too long`), which closes
`recvCh` and is reported as a closed connection.

Writer:

```go
payload := append(msg, '\n')
t.writeMu.Lock(); defer t.writeMu.Unlock()
t.stdin.Write(payload)
```

Writes are serialized. A write error is returned to the caller; the supervisor is not
notified directly but the process usually dies soon after, which closes `doneCh`.

### stderr handling

The last 10 stderr lines are retained verbatim and joined with `" | "` by `LastStderr()`.
That method is **not** part of `UpstreamTransport`; the multiplexer type-asserts:

```go
if sp, ok := s.tr.(interface{ LastStderr() string }); ok { ... }
```

The tail appears in initialize-handshake errors and in process-exit errors, which is the
primary debugging channel for a misconfigured child.

stderr is otherwise not logged and not exposed over the control API.

### Shutdown

`Close` is `sync.Once`-guarded: close stdin, then `Process.Kill()`. There is no SIGTERM, no
MCP shutdown request and no grace period. `--die-with-parent` handles orphans when the daemon
dies abnormally.

`waitProcess` calls `cmd.Wait()`, enriches an error with the stderr tail, sends it on
`doneCh`, and closes the channel. The supervisor's exit watcher consumes exactly one value.

## Streamable HTTP transport

### Startup

`Start` only validates that `url` is non-empty. No connection is opened, no handshake is
performed and no health check runs. The first `Send` is the first network activity.

The client is `&http.Client{Timeout: 60 * time.Second}`. That timeout applies to the whole
request including body read, so an upstream that streams slowly for 61 seconds fails.

### Sending

```go
POST <url>
Content-Type: application/json
Accept: application/json, text/event-stream
<configured headers>              # resolved from config.Headers
Mcp-Session-Id: <sid>             # once the server has assigned one
<json-rpc body>
```

Configured headers are applied **after** the defaults, so a header map containing
`Content-Type` or `Accept` overrides them. `Authorization: Bearer secret://name` works
because the supervisor resolved it before the transport was built.

The call blocks until the response body has been fully consumed, so concurrent calls from
multiple goroutines each occupy their own HTTP request; there is no multiplexing over one
connection.

### Response handling

| Response | Behavior |
| --- | --- |
| any response with `Mcp-Session-Id` | stores the new session ID |
| 404 **and** a session ID was set | clears the session ID, returns `ErrSessionExpired` |
| 404 with no session ID | treated as a generic HTTP error |
| 202 | success with no body (notification acknowledgment) |
| other non-2xx | `upstream HTTP <code>: <first 4 KiB of body>` |
| `Content-Type: text/event-stream` | parse SSE frames into `recvCh` |
| other 2xx with a JSON body | one frame into `recvCh` |
| 2xx with empty body | nothing delivered |

`ErrSessionExpired` is exported and is the only error the multiplexer retries.

### SSE parsing

```go
for scanner.Scan() {
    line := scanner.Text()
    if !strings.HasPrefix(line, "data:") { continue }
    payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
    if payload == "" || payload == "[DONE]" { continue }
    if json.Valid(payload) { recvCh <- payload }
}
```

- Only `data:` lines are read. `event:`, `id:` and `retry:` are ignored.
- Multi-line `data:` fields are treated as independent frames, which is fine for compact
  JSON-RPC but wrong for SSE payloads split across lines.
- The stream remains open until the server closes it or the 60-second client timeout fires.
  A long-lived GET-style SSE endpoint would therefore block `Send`; Outpost never issues GET.

### Liveness gap

`Done()` returns `doneCh`, but nothing ever writes to it. Only `Close()` closes the channel.
The supervisor's exit watcher blocks forever on `tr.Done()` for HTTP upstreams, so:

- an HTTP upstream that starts returning 500s is never restarted automatically;
- `restart_count` stays 0 for HTTP failures;
- the circuit breaker never trips for HTTP;
- recovery depends on the per-call `ErrSessionExpired` retry or a manual
  `outpost upstream restart`.

### Close race

`Close` closes `recvCh`. If a `Send` is in flight and later delivers a response, it writes to
a closed channel and panics. The supervisor generally cancels the context before closing, and
`Send` uses that context for its HTTP request, so the window is small but real.

## Comparison

| Aspect | stdio | streamable_http |
| --- | --- | --- |
| Process | yes, optionally under bwrap | no |
| Framing | newline-delimited JSON | HTTP body or SSE `data:` |
| Max frame | 10 MiB | 10 MiB (body) |
| Concurrency | serialized writes, concurrent reads | one HTTP request per call |
| Session state | none | `Mcp-Session-Id` |
| Crash detection | process exit via `Done` | none |
| Retry on expiry | n/a | one retry via `ErrSessionExpired` |
| Secrets path | env (visible in argv under bwrap) | headers |
| PID | child PID | 0 |
| Startup validation | command, bwrap presence | URL only |

## Tests

There are no unit tests for either transport. The multiplexer test supplies a fake
implementation of the interface, so framing and HTTP handling are only exercised in manual
runs.

## See also

- [Supervisor](supervisor.md) — restart triggers and the liveness gap.
- [Configuration reference](../guides/configuration.md) — `sandbox` and `headers` fields.
- [Troubleshooting](../guides/troubleshooting.md) — handshake and bwrap failures.
