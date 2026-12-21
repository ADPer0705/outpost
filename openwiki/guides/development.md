---
type: how-to
title: Development
description: Build and test Outpost — pure-Go binary plus embedded web UI, package layering, doc.go and test conventions, e2e tiers, and releases.
tags: [guide, development, contributing, testing, build]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-f2dfa02964b3dd2757436dbe
    resource: repo://internal/cli/doc.go
  - id: openwiki-source-26b8d16bf1495252d8124854
    resource: repo://internal/core/doc.go
  - id: openwiki-source-a0af64aa69977ee60e3a6979
    resource: repo://internal/daemon/doc.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-caf467467bf23d93e1e0e4d0
    resource: repo://web/embed.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Development

Outpost is a single Go module (`github.com/ADPer0705/outpost`, Go 1.26+) producing one `CGO_ENABLED=0` binary, plus a React/Vite web UI (Node.js 22+) embedded into that binary. Linux is required at runtime (Bubblewrap, Landlock, seccomp, Unix sockets).

## Build and test

```bash
make build          # npm ci + vite build (web UI), then pure-Go build with ldflags version/commit
make build-ui       # UI only: npm --prefix web ci && npm --prefix web run build
make test           # go test -race -v ./...
make vet            # go vet ./...
make fmt            # gofmt -w .
make test-ui        # tsc --noEmit + vite build
make dev-ui         # vite dev server for UI work
```

Version metadata is injected at link time (`-X …/internal/version.Version/-X …Commit`); `make build` reads the short git commit automatically. The embedded UI degrades gracefully: if `web/dist` was not built, `web.DistFS` serves a minimal fallback page so plain `go build ./...`/`go test ./...` still pass without Node.

## Package conventions

- **Layering is acyclic:** leaf packages (`core`, `config`, `secrets`, `version`) import no other internal packages; middle packages depend downward; `daemon` is the composition root. New cross-package contracts go in interfaces at the consumer (see how `discovery`/`hitl` implement multiplexer hooks without cycles).
- **Every package carries a `doc.go`** — architecture role, invariants, bounds, and caveats. Treat it as part of the change: if behavior changes, the doc must change with it. The [Package map](../reference/package-map.md) indexes these.
- **Tests sit 1-to-1 beside the code** (`policy.go`/`policy_test.go`) and lean on package docs for the cases that matter: nil receivers, fail-closed paths, boundary caps, reload behavior. Security stages are deterministic and clock-injectable (`now` fields) — follow that pattern instead of `time.Now` in logic under test.
- **CLI tests are sequential:** `internal/cli` binds package-level `GlobalOpts` state (reset by `NewRootCmd`), so CLI/e2e tests must not use `t.Parallel()` and must reset `GlobalOpts` in cleanup.
- **Fail closed is the house style:** nil-safe exported methods, deny-on-unknown verdicts, bounded caches with eviction. PRs that add a stateful stage should document its bounds next to the code.

## End-to-end tests

`test/e2e` drives the real binary/CLI: `cli_control_test.go` (init, client/secret CRUD, doctor, serve/status/reload, approvals+TOTP, audit tail/verify, TOFU live vs offline), `detector_transport_test.go` (semantic scoring, HTTP/OAuth/mTLS transports, SafeDialer), `discovery_tofu_test.go` (preflight, sanitizer, compiler, TOFU lifecycle), `gateway_test.go` and `pipeline_test.go` (stage behavior). New user-visible behavior should land with a Tier-1 e2e case in the matching file.

## Releases

```bash
make release-tarball   # dist/outpost-v2.2.0-linux-amd64.tar.gz + SHA256SUMS (binary, unit, README, LICENSE)
make service-install   # systemd user unit to ~/.config/systemd/user
```

The GitHub release installer (`deploy/install.sh`) verifies SHA-256 before installing. See [Installation and releases](installation.md).

## Adding things

- **New pipeline stage:** implement `interceptor.Interceptor`, wire it in `daemon.New`'s `NewPipeline` argument list (order is security-significant — see [Request lifecycle](../architecture/request-lifecycle.md)), and give it a `doc.go`-style rationale plus bounds.
- **New config:** add the field to `internal/config/types.go` (tri-state `*bool` for secure-by-default toggles), validate in `validate.go`, and document the default + reload behavior in the [Configuration reference](../reference/configuration.md).
- **New CLI command:** add it under `internal/cli` with JSON parity (every human output has a `--json` form), group it in the Cobra groups, and route mutations through the shared `admin.Service` so CLI and UI stay consistent.
