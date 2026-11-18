---
type: guide
title: Development guide
description: Building, testing and extending Outpost, with the Makefile targets, dependency state, package conventions, test matrix and the four extension seams.
tags: [development, build, testing, make, interfaces, contributing]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-18T17:36:46.955Z
sources:
  - id: openwiki-source-7bd911fdd3026b7b031a01e3
    resource: repo://go.mod
  - id: openwiki-source-4a8f7707a363504d88814b7a
    resource: repo://internal/cli/client.go
  - id: openwiki-source-0e5641373e8224986d3948bc
    resource: repo://internal/cli/init.go
  - id: openwiki-source-d87060bdb883c1564b38939b
    resource: repo://internal/cli/root.go
  - id: openwiki-source-54668d605423fb4b1f9f3e2f
    resource: repo://internal/cli/version.go
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-8e20c71818a06e5a8a9a5070
    resource: repo://internal/interceptor/policy_test.go
  - id: openwiki-source-66a646f8ebad359251bd701d
    resource: repo://internal/multiplexer/multiplexer_test.go
  - id: openwiki-source-ea191b274045d73b05fc7a5f
    resource: repo://internal/secrets/vault_test.go
  - id: openwiki-source-6d7eb46c866109ce48bdd816
    resource: repo://internal/supervisor/supervisor_test.go
  - id: openwiki-source-c639d7f2ce7feaa1a2b2363d
    resource: repo://internal/version/version_test.go
  - id: openwiki-source-d7020a16bee4dd2b35383c30
    resource: repo://internal/version/version.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
generated: { by: "opencode", at: "2026-11-18T17:36:46.955Z" }
---

# Development guide

Outpost is a small Go program with no code generation, no build tags and no external
services required to run it. You can build and test it with the Go toolchain alone.

## Prerequisites

| Requirement | Version in this tree |
| --- | --- |
| Go | `go.mod` declares `go 1.26.8`; the tree builds with Go 1.27.x |
| Bubblewrap | only for sandboxed stdio upstreams and `outpost doctor` |
| tesseract, ONNX, MCP SDKs | not used by this implementation |

No `cgo`, no Rust, no Node build step. The daemon itself talks to stdio children and HTTP
upstreams using only the standard library.

## Makefile targets

```make
VERSION ?= 1.0.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT)
```

| Target | Command | Notes |
| --- | --- | --- |
| `make build` | `go build -trimpath -ldflags "…" -o outpost ./cmd/outpost` | writes `./outpost` |
| `make install` | build, then `install -Dm755 outpost ~/.local/bin/outpost` | installs to `$HOME/.local/bin` |
| `make test` | `go test -race -v ./...` | race detector always on |
| `make vet` | `go vet ./...` | clean in this tree |
| `make fmt` | `gofmt -w .` | formats the whole tree |
| `make service-install` | install + copy systemd unit + `daemon-reload` | user unit, not system |
| `make clean` | removes `./outpost` | |

`VERSION` and `COMMIT` are overridable:

```bash
make build VERSION=1.1.0-rc1
```

`internal/version.String()` returns `1.1.0-rc1 (<commit>)` when the commit is known, and
`1.1.0-rc1` when it is `unknown` or empty. `outpost version` prints that full string and
ignores `--json`, while `outpost --version` uses Cobra's `Version` field, which holds the raw
build version without the commit suffix.

## Dependencies

Actually imported:

| Module | Used by |
| --- | --- |
| `github.com/spf13/cobra` | `internal/cli` |
| `gopkg.in/yaml.v3` | `internal/config` |

Declared but unused by any import:

| Module | Status |
| --- | --- |
| `github.com/modelcontextprotocol/go-sdk` | unused; MCP is hand-rolled |
| `github.com/yosida95/uritemplate/v3` | unused |
| `golang.org/x/crypto` | unused; AES comes from stdlib |
| `golang.org/x/oauth2` | unused |
| `golang.org/x/sys` | unused |

`cobra` is also marked `// indirect` while being directly imported. `go mod tidy` would
rewrite `go.mod` substantially; the current file is stale relative to the code. Running tidy
is safe for the build but will produce a large diff.

## Package conventions

- Every package lives under `internal/`; nothing is importable by other modules.
- `internal/core` imports nothing internal. Keep it that way: it defines `JSONRPCMessage`,
  `JSONRPCError`, `CallContext`, `Decision`, `DecisionAction` and `UpstreamState`.
- `doc.go` files are mostly bare `package X` with the occasional comment; they are not
  documentation sources.
- `internal/daemon` is the only package allowed to import the full subsystem set.
- Comments are written as captions above exported identifiers, for example
  `// EvaluatePolicy resolves whether a client can invoke a specific upstream tool.`
- Errors are wrapped with `fmt.Errorf("...: %w", err)`; user-facing CLI errors are returned
  from `RunE` and printed once in `main`.
- No logging framework. The daemon uses `fmt.Printf`/`fmt.Fprintf`, and structured events go
  to the audit logger.

## Test matrix

| Package | File | Invariant proved |
| --- | --- | --- |
| `interceptor` | `policy_test.go` | first-match rule ordering; wildcard allow after deny; unknown client denied; default deny |
| `multiplexer` | `multiplexer_test.go` | policy filtering in `tools/list`; namespacing; 20 concurrent calls keep their own IDs |
| `secrets` | `vault_test.go` | key mode `0600`; set/get; `secret://` resolution; missing reference errors; delete empties vault |
| `supervisor` | `supervisor_test.go` | on-demand start; idle reaping to `STOPPED`; circuit breaker to `FAILED` after `max_restarts` |
| `version` | `version_test.go` | commit suffix formatting for unknown, empty and known commits |

Five of thirteen packages have tests. `cli`, `config`, `control`, `ingress`, `transport`,
`audit`, `daemon` and `core` have none.

Test style:

- Table-driven where there are multiple cases (`policy_test.go`, `version_test.go`).
- Fakes implement `transport.UpstreamTransport` instead of spawning processes.
- The supervisor test sleeps on real timers (500 ms backoff, 50 ms idle), so the suite takes
  about 1.5 seconds.
- `multiplexer_test.go` passes a nil audit logger, exercising the nil guard.

Run one test:

```bash
go test ./internal/supervisor -run TestSupervisorIdleReaperAndCircuitBreaker -v
```

## Manual smoke test

Use throwaway XDG directories so you do not touch your real config:

```bash
export XDG_CONFIG_HOME=/tmp/opencode/outpost-dev/config
export XDG_RUNTIME_DIR=/tmp/opencode/outpost-dev/run
mkdir -p "$XDG_RUNTIME_DIR"

go build -o /tmp/opencode/outpost ./cmd/outpost
/tmp/opencode/outpost init
/tmp/opencode/outpost client add smoke
# prints a token; export it
export TOKEN=op_live_…

/tmp/opencode/outpost serve &
/tmp/opencode/outpost status
curl -sS http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Caveats:

- `init` writes the data directory to `$HOME/.local/share/outpost` regardless of
  `XDG_DATA_HOME`; only the config and socket honor XDG variables.
- The seeded `example-fs` upstream needs `npx` and network access.
- `client add` defaults `--profile` to `dev-standard`, which the seeded config defines as
  deny-by-default with `example-fs` grants for `read_*` and `list_*`. A fresh client
  therefore sees those tools once the upstream starts, and nothing else.

## Extension seams

### Adding an interceptor

```go
type Interceptor interface {
    Name() string
    OnRequest(ctx context.Context, call *core.CallContext) core.Decision
    OnResponse(ctx context.Context, call *core.CallContext, resp *core.JSONRPCMessage) core.Decision
}
```

Steps:

1. Implement the interface in `internal/interceptor` (or a new package under `internal/`).
2. Return `core.Decision{Action: core.ActionAllow}` to pass through, or
   `{Action: core.ActionDeny, Reason: "…", Code: -32001}` to block.
3. Register it in `daemon.New`:

```go
pipeline := interceptor.NewPipeline(
    interceptor.NewPolicyInterceptor(getCfg),
    myInterceptor{},
)
```

Ordering: request interceptors run in registration order and short-circuit on the first
non-allow decision; response interceptors run in reverse. The audit record is written by the
multiplexer **after** the response pipeline, so an interceptor denial is what gets recorded.

Mutating `resp` in `OnResponse` is allowed and is the only supported way to transform a
result today.

### Adding a transport

1. Implement `transport.UpstreamTransport`.
2. Add a case to `transport.Build`.
3. Decide what `Done()` means. If it never receives, document that the supervisor cannot
   restart this transport (as is true for HTTP).
4. Implement `LastStderr() string` if handshake failures need diagnostics; the multiplexer
   discovers it by type assertion.
5. Ensure `Close()` is idempotent and does not close `Receive()` while a `Send` is in flight.

### Adding a CLI command

```go
func newThingCmd() *cobra.Command { … }

root.AddCommand(
    …,
    newThingCmd(),
)
```

Conventions:

- Use `cobra.ExactArgs`/`RangeArgs` for positional validation.
- Respect `GlobalOpts.JSON` and print JSON through `cli.PrintJSON`.
- Return errors; `main` prints `error: <err>` to stderr and exits 1.
- Read config with `config.Load(GlobalOpts.ConfigPath)`; talk to a running daemon with
  `control.NewClient(GlobalOpts.SocketPath)`.

### Adding a control operation

1. Extend `control.Controller`.
2. Implement it on `daemon.Daemon`.
3. Register a route in `control.NewServer`.
4. Add a client method in `internal/control/client.go`.

Because `Controller` is satisfied structurally, a missing method is a compile error at the
`control.NewServer(socketPath, d)` call.

## Debugging tips

| Need | Technique |
| --- | --- |
| See why a child failed to start | the stderr tail is appended to initialize and exit errors |
| Inspect raw audit events | `outpost audit tail --json --lines 100` |
| Check policy without a daemon | `outpost policy check <client> <upstream> <tool>` |
| Verify bwrap | `outpost doctor`, or run the generated bwrap line by hand |
| Observe concurrent behavior | `go test -race ./...` |
| Run a second daemon | give it a different `--socket`, but they will fight over `listen` |

## See also

- [Configuration loader](../components/config-loader.md) — config conventions.
- [CLI reference](../reference/cli.md) — command patterns.
- [Architecture overview](../architecture/overview.md) — package responsibilities.
