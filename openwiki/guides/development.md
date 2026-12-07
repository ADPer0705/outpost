---
type: guide
title: Development Guide
description: Repository layout, minimal Go 1.26 and Rust Cargo dependencies, build, release, and test targets, cross-OS vet checks, kernel sandbox TestMain shims, Tier-1/Tier-2 E2E suites, and interceptor extension seams.
tags: [development, build, testing, go, rust, makefile, architecture]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:24:39.763Z
sources:
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-d400b1fe446549f592471058
    resource: repo://detector/Cargo.toml
  - id: openwiki-source-34e1df5edf39d6a04c25e64d
    resource: repo://detector/src/main.rs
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
  - id: openwiki-source-a72c94796bf1dc5b5c9dba20
    resource: repo://internal/daemon/daemon.go
  - id: openwiki-source-c2f6c92d6210158f582f15bf
    resource: repo://internal/daemon/security_bench_test.go
  - id: openwiki-source-b6914ccc8c71333608add03b
    resource: repo://internal/interceptor/pipeline.go
  - id: openwiki-source-8e20c71818a06e5a8a9a5070
    resource: repo://internal/interceptor/policy_test.go
  - id: openwiki-source-71c60c97bd8ddbabffb64179
    resource: repo://internal/sandbox/sandbox_linux_test.go
  - id: openwiki-source-ea191b274045d73b05fc7a5f
    resource: repo://internal/secrets/vault_test.go
  - id: openwiki-source-d7020a16bee4dd2b35383c30
    resource: repo://internal/version/version.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-d70b928d9310e709d28e84f1
    resource: repo://test/e2e/helpers_test.go
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Development Guide

Outpost v2.1.0 comprises a lean Go daemon (`./outpost`, zero CGO) and an optional Rust ONNX inference worker (`detector/target/release/outpost-detector`).

## Toolchains and minimal dependency footprint

- **Go module ([`go.mod`](../../go.mod#L1-L15)):** Targets `go 1.26.8` with four direct dependencies: `github.com/spf13/cobra`, `golang.org/x/sys` (seccomp/Landlock/rlimit syscalls), `golang.org/x/time` (token-bucket rate limiter), and `gopkg.in/yaml.v3`, plus two indirect Cobra dependencies (`mousetrap`, `pflag`).
- **Rust detector crate ([`detector/Cargo.toml`](../../detector/Cargo.toml#L1-L22)):** Rust `2024` edition depending on `ort` (`=2.0.0-rc.15`), `tokenizers`, `serde`, and `serde_json`, compiled with release stripping and thin LTO (`profile.release`).

## Build, install, release, and verification workflow

[`Makefile`](../../Makefile#L1-L56) and [`.github/workflows/release.yml`](../../.github/workflows/release.yml#L1-L45) define the standard build, packaging, and test entrypoints:

| Target | Command | Output / Purpose | Source |
| --- | --- | --- | --- |
| `make build` | `go build -trimpath -ldflags ... -o outpost ./cmd/outpost` | Builds `./outpost` injecting `internal/version.Version` (`2.1.0`) and git `Commit` | [Makefile#L1-L16](../../Makefile#L1-L16) |
| `make build-detector` | `cargo build --release --manifest-path detector/Cargo.toml` | Produces `detector/target/release/outpost-detector` | [Makefile#L18-L19](../../Makefile#L18-L19) |
| `make install` | `install -Dm755 ...` | Installs `outpost` (and `outpost-detector` if built) to `~/.local/bin` | [Makefile#L21-L23](../../Makefile#L21-L23) |
| `make release-tarball` | `tar -C dist/stage -czf dist/outpost-v...` | Packages `outpost`, `outpost-detector`, `outpost.service`, `README.md`, `LICENSE`, and `dist/SHA256SUMS` | [Makefile#L25-L35](../../Makefile#L25-L35) |
| `make test` | `go test -race -v ./...` | Runs all Go race-enabled suites | [Makefile#L37-L38](../../Makefile#L37-L38) |
| `make test-detector` | `cargo test --manifest-path detector/Cargo.toml` | Runs Rust unit tests in `detector/src/main.rs` | [Makefile#L40-L41](../../Makefile#L40-L41) |
| `make vet` | `go vet ./...` | Static analysis (verify cross-platform stubs with `GOOS=darwin GOARCH=arm64 go vet ./...`) | [Makefile#L43-L44](../../Makefile#L43-L44) |

When verifying changes to Rust inference code, also run `cargo clippy --manifest-path detector/Cargo.toml --no-deps -- -D warnings`. When testing configuration changes, validate with `./outpost preflight --strict -c internal/config/outpost.example.yaml`.

## Testing kernel containment and full-daemon security

- **In-sandbox `TestMain` shims:** Both [`internal/sandbox/sandbox_linux_test.go`](../../internal/sandbox/sandbox_linux_test.go) and [`internal/daemon/security_bench_test.go`](../../internal/daemon/security_bench_test.go) intercept `os.Args[1] == "__sandbox-exec"` so the `go test` binary itself mounts cleanly at `/.outpost-exec` inside `bwrap` without requiring a prebuilt `./outpost` binary. Kernel sandbox tests skip gracefully if `bwrap` user namespaces or `python3` are unavailable on the runner.
- **Subsystem & E2E coverage:** Unit tests exercise canonicalization, policy `max_tier`/glob ordering ([`policy_test.go`](../../internal/interceptor/policy_test.go)), Vault round-trips and HKDF domain separation ([`vault_test.go`](../../internal/secrets/vault_test.go)), TOFU pins, rate-limit pruning, TOTP replay rejection, SafeDialer/stdio/OAuth transports, and detector timeouts, while `security_bench_test.go` and the Tier-1/Tier-2 end-to-end suite in [`test/e2e/`](../../test/e2e/helpers_test.go#L1-L80) (using multi-persona `TestMain` shims for `outpost-detector`, `__mock-mcp-stdio`, and `__sandbox-exec`) verify the full daemon against exploit and benign corpora. Rust unit tests verify ONNX windowing, pooling, and softmax edge cases ([`detector/src/main.rs#L972-L1311`](../../detector/src/main.rs#L972-L1311)).
- **Tag-triggered release pipeline ([`release.yml`](../../.github/workflows/release.yml#L1-L45)):** Pushing a `v*` tag vets Go code, runs `go test -race` across unit packages (excluding `/test/e2e`), runs `cargo test`, builds the `linux/amd64` release tarball with `make release-tarball`, verifies `SHA256SUMS`, and publishes the GitHub Release assets consumed by [`scripts/install.sh`](../../scripts/install.sh).

## Architecture extension seams

- **Pipeline interceptors ([`interceptor/pipeline.go#L18-L202`](../../internal/interceptor/pipeline.go#L18-L202), [`daemon/daemon.go#L278-L286`](../../internal/daemon/daemon.go#L278-L286)):** Implement `Name()`, `OnRequest()`, and `OnResponse()`. In [`daemon.New`](../../internal/daemon/daemon.go#L278-L286), seven stages register in order (`ratelimit` -> `policy` -> `arg_inspector` -> `taint` -> `session_fsm` -> `dlp` -> `sanitizer`). `RunRequest` runs forward enforcing precedence `Deny > Suspend > Mutate > Allow`, while `RunResponse` executes in reverse registration order (onion model) composing `Mutate` transformations and short-circuiting on `Deny`.
- **Transport, Sandbox, and Control seams:** Implement `UpstreamTransport` for new wire drivers, `SandboxHook` for OS-specific confinement (`sandbox_other.go` preserves non-Linux builds), and `control.Controller` for new admin APIs without coupling `internal/control` to `internal/daemon`.

## See also

- [Installation & Releases](installation-and-releases.md) — GitHub Release installer, tarballs, and systemd distribution.
- [Architecture overview](../architecture/overview.md) — package layering and control boundaries.
- [Configuration reference](configuration.md) — `outpost.yaml` schema for local testing.
