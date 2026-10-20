# Development

## Requirements

- Go `1.26.8` or newer (the installed toolchain used for verification was
  `go1.26.9`).
- Network access only for `go mod download`; runtime tests use loopback and
  temporary binaries.

## Build and test

```sh
make build            # bin/outpost
make example-server   # bin/echo-server
make test             # all unit and e2e tests
make test-short       # skips tests marked testing.Short
make vet
make fmt              # gofmt -w .
make tidy             # go mod tidy
```

For a release-style verification pass:

```sh
go test -count=1 ./...
go test -count=1 -race ./...
go vet ./...
gofmt -l .            # must print nothing
make build
./bin/outpost version # 0.0.1
```

The e2e tests build real `outpost` and `echo-server` binaries into a temporary
directory. They cover:

- a stdio upstream forwarded through the HTTP agent interface
- tool, prompt, resource and completion forwarding
- list-change propagation from an upstream to a subscribed agent
- authentication failures and health output
- a Streamable HTTP upstream with resource templates, completion, result URI
  rewriting and `input_required` pass-through
- a stdio agent interface, which also proves stdout is protocol-only
- an older `2024-11-05` handshake against the stateless HTTP endpoint

`go test -short ./...` skips the e2e package's expensive binary builds.

## Package layout

| Path | Contents |
| --- | --- |
| `cmd/outpost` | Binary entry point; delegates to `internal/cli` |
| `examples/echo-server` | Small stdio MCP server used by examples and e2e |
| `internal/cli` | Commands, flag parsing, exit codes and output formatting |
| `internal/config` | YAML model, defaults, expansion, validation, save/load |
| `internal/agent`, `internal/credential` | Bearer token verification and Argon2id |
| `internal/upstream` | Connection supervisors, transports, request forwarding |
| `internal/router` | Exposed-name/URI routing and template matching |
| `internal/gateway` | Agent-facing MCP server and registry reconciliation |
| `internal/interceptor` | Request event model, chain and audit interceptor |
| `internal/server` | Wiring, HTTP routes, health, startup/shutdown |
| `internal/telemetry` | Logging, audit, metrics and event bus |
| `internal/health` | Health wire types |
| `internal/version` | Version variables overridden by linker flags |
| `internal/e2e` | End-to-end tests against real processes |

## Design conventions

- Keep stdout protocol-only in stdio mode. Any new startup or diagnostic output
  must go to the configured logger (stderr in stdio mode), never directly to
  stdout.
- Keep raw configuration values unexpanded until runtime. Configuration saves
  must preserve `${VAR}` references.
- Validate unknown YAML fields and invalid durations at load time.
- Treat upstream-provided values as untrusted for shape, not for policy: skip
  nil items, malformed schemas and invalid templates rather than crashing.
- Preserve MCP params and result fields when forwarding. When adding a new
  method, copy `_meta`, `inputResponses` and `requestState` where the SDK type
  provides them.
- Add regression tests for bugs at the lowest layer that can reproduce them,
  plus an e2e assertion when the behavior crosses a transport boundary.
- Use the existing section-comment style in CLI files and keep error messages
  actionable.

## Versioning

`internal/version.Version` defaults to `0.0.1`; the `Makefile` also defaults
`VERSION` to `0.0.1`. Linker flags set the version, commit and build date:

```sh
make build
# or override:
make build VERSION=0.0.2
```

`version.String()` prints only the version when no commit is configured, and
`VERSION (COMMIT)` otherwise. Document user-visible changes in
[CHANGELOG.md](../CHANGELOG.md) and keep the README's current-version line in
sync.
