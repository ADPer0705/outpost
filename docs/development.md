# Development

## Requirements

- Go `1.26.8` or newer (the installed toolchain used for verification was
  `go1.26.9`).
- Rust and Cargo for the detector worker (`make detector`). The Go build and
  the automated test suite run without them; only the opt-in real-model test
  and manual runs need the worker binary.
- Network access only for `go mod download` and the first `cargo build`
  (crates plus the ORT archive). Runtime tests use loopback and temporary
  binaries. Real model artifacts and Tesseract are not required for the
  automated test suite.

## Build and test

```sh
make build            # bin/outpost
make example-server   # bin/echo-server
make detector         # bin/outpost-detector (Rust; needs cargo)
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
./bin/outpost version # 0.4.0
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
- security request blocking, result blocking, metadata sanitization and
  quarantine, security health, metrics, `/events`, and startup failure without
  model artifacts or a working worker
- default-enforce capability quarantine, health reporting and CLI approval
- two agents with disjoint authorization rules, generic denials, filtered
  discovery, and `outpost_refresh` granted on one agent but not the other
- default-enforced Bubblewrap stdio isolation, sandbox health fields, and
  fail-closed startup when `OUTPOST_BWRAP` points at a missing backend

The e2e security tests build `internal/testutil/fakeworker`, a small Go binary
that speaks the worker's stdio protocol and classifies by the
`OUTPOST_E2E_INJECTION` marker. It also implements several failure modes (hang,
exit, die mid-response, malformed frames) used by the supervisor tests. No
model is downloaded or run. Unit tests cover the worker client, model
resolution and pull verification, the Tesseract adapter, inspector, cache,
chunking, fail-closed behavior, MCP extraction, metadata policy, interceptor
enforcement and audit records.

Credential and OAuth tests use only loopback fixtures. They cover `${credential}`
parsing/redaction, environment and file sources, preflight failures, stdio env
stripping, bearer headers, URL userinfo conversion, token-file permissions and
atomic saves. `internal/upstream/oauth_integration_test.go` runs a fake
authorization server and protected MCP resource through real discovery, DCR,
PKCE, issuer validation, login, token persistence, and a restart with an
expired token that refreshes and rewrites the token file.

Capability-integrity tests cover canonical hashing, TOFU/manual trust,
additions/changes/removals/readds, incomplete discovery, duplicate identities,
baseline and pending storage permissions/corruption/symlinks, observe mode,
gateway filtering and health, CLI status/list/diff/approve, raw-definition
hashing before scanner rewriting, and the default-enforce e2e quarantine and
approval flow.

An opt-in test runs the real Rust worker against real artifacts:

```sh
make detector
OUTPOST_REAL_MODEL=1 \
OUTPOST_REAL_MODEL_DIR=/path/to/dir-with-model.onnx-and-tokenizer.json \
OUTPOST_DETECTOR_PATH=$PWD/detector/target/release/outpost-detector \
go test ./internal/security/detector/worker/ -run TestRealModel
```

It only checks the plumbing — labels for one benign and one obviously malicious
string — not model quality.

`go test -short ./...` skips the e2e package's expensive binary builds.

## Package layout

| Path | Contents |
| --- | --- |
| `cmd/outpost` | Binary entry point; delegates to `internal/cli` |
| `examples/echo-server` | Small stdio MCP server used by examples and e2e |
| `internal/cli` | Commands, flag parsing, exit codes and output formatting |
| `internal/config` | YAML model, defaults, expansion, validation, save/load |
| `internal/agent` | Agent bearer-token verification and Argon2id storage |
| `internal/credential` | Redacting secret type, credential references, env/file sources |
| `internal/credential/resolver` | Per-server runtime resolution, preflight and env stripping |
| `internal/oauth` | Versioned token store, runtime refresh, loopback login |
| `internal/capability` | Canonical definitions, baselines, pending changes, TOFU/manual trust, enforce/observe decisions |
| `internal/authorization` | Per-principal policy compilation, deny-overrides decisions and exposed-name matching |
| `internal/upstream` | Connection supervisors, transports, request forwarding |
| `internal/router` | Exposed-name/URI routing and template matching |
| `internal/gateway` | Per-principal agent-facing MCP server views and policy-filtered registry reconciliation |
| `internal/interceptor` | Request event model, chain, security enforcement and audit interceptor |
| `internal/security` | Generic artifacts, detector/OCR interfaces, inspector, cache, status |
| `internal/security/mcpguard` | MCP request/result extraction, schema/metadata walking, sanitization/quarantine |
| `internal/security/detector/worker` | Supervised ONNX worker client; probe and classify protocol |
| `internal/security/models` | Pinned model manifest, cache resolution, verified `models pull` downloads |
| `detector/` | Rust ONNX worker: tokenizer windowing and batched local inference |
| `internal/security/ocr` | Optional Tesseract image-to-text adapter |
| `internal/testutil` | Fake worker binary and shared test helpers |
| `internal/server` | Wiring, detector probe, HTTP routes, health, startup/shutdown |
| `internal/telemetry` | Logging, audit, metrics and event bus |
| `internal/health` | Health wire types |
| `internal/version` | Version variables overridden by linker flags |
| `internal/e2e` | End-to-end tests against real processes |

## Design conventions

- Keep stdout protocol-only in stdio mode. Any new startup or diagnostic output
  must go to the configured logger (stderr in stdio mode), never directly to
  stdout.
- Keep raw configuration values unexpanded until runtime. Configuration saves
  must preserve `${VAR}` references and `${credential:NAME}` declarations.
- Never persist a resolved static credential. Resolve it at connection time and
  pass it only to the transport that needs it. Use `credential.Secret` so
  accidental formatting, JSON and slog output are redacted.
- Keep OAuth login separate from `serve`. The runtime handler must never prompt,
  open a browser, or start a callback listener. Return `ErrReauthRequired` for
  interactive authorization failures.
- Keep token files and temporary files mode `0600`; create parent directories
  `0700`; use atomic replacement. Never put access/refresh tokens or client
  secrets in logs, audit records, events or agent-visible errors.
- Keep capability baselines and pending reports mode `0600` in a `0700`
  directory, reject symlinks and writable directories, and hash raw upstream
  definitions before any prompt-injection sanitization. Never use rewritten or
  sanitized values as the integrity baseline, and never log or expose pending
  definitions. Capability approval is not authorization or a substitute for
  prompt-injection inspection.
- Keep authorization fail-closed and deny-by-default. Identity must come only
  from verified token data or a fixed transport principal, never from
  `clientInfo`, session IDs or request metadata. Filter each principal's MCP
  server view rather than filtering a shared registry, so lists, discovery,
  notifications and caches cannot leak. Denied calls must return the same
  generic unknown result as names that do not exist. Policy matching uses
  exposed names and URIs, and `server: "*"` must not grant built-ins.
- Validate unknown YAML fields and invalid durations at load time.
- Treat upstream-provided values as untrusted for both shape and content: skip
  nil items, malformed schemas and invalid templates rather than crashing, and
  route every text-bearing request/result/metadata field through the security
  adapter. New MCP fields or protocol types must be added to extraction and
  tests; do not assume an unlisted field is safe.
- Security must stay fail-closed. A missing inspector, detector error, malformed
  detector response, unscannable binary content or unknown label is a blocking
  condition, never a bypass. Prompt-injection protection has no configuration
  switch.
- Keep policy-independent primitives in `internal/security`; put MCP-specific
  field knowledge in `internal/security/mcpguard`. Report findings by path and
  content hash, never by copying flagged content into logs, events or audit.
- Preserve the fixed detector contract: labels `SAFE`/`INJECTION`, model-card
  threshold `0.5`, no training, benchmarking or threshold calibration in this
  repository. External model artifacts are pinned in
  `internal/security/models` (repository revision, SHA-256 and size); change a
  pin only deliberately, together with its documentation.
- Preserve MCP params and result fields when forwarding. When adding a new
  method, copy `_meta`, `inputResponses` and `requestState` where the SDK type
  provides them.
- Add regression tests for bugs at the lowest layer that can reproduce them,
  plus an e2e assertion when the behavior crosses a transport boundary.
- Use the existing section-comment style in CLI files and keep error messages
  actionable.

## Versioning

`internal/version.Version` defaults to `0.4.0`; the `Makefile` also defaults
`VERSION` to `0.4.0`. Linker flags set the version, commit and build date:

```sh
make build
# or override:
make build VERSION=0.1.1
```

`version.String()` prints only the version when no commit is configured, and
`VERSION (COMMIT)` otherwise. Document user-visible changes in
[CHANGELOG.md](../CHANGELOG.md) and keep the README's current-version line in
sync.
