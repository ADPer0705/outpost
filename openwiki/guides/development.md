---
type: guide
title: Development guide
description: Repository layout, minimal Go 1.26 and Rust Cargo dependencies, build and test targets, cross-OS vet checks, kernel sandbox TestMain shims, and interceptor extension seams.
tags: [development, build, testing, go, rust, makefile, architecture]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-25T20:45:46.386Z
sources:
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
generated: { by: "antigravity", at: "2026-11-25T20:45:46.386Z" }
---

# Development guide

Outpost v2.0.0 comprises a lean Go daemon (`./outpost`, zero CGO) and an optional Rust ONNX inference worker (`detector/target/release/outpost-detector`).

## Toolchains and minimal dependency footprint

- **Go module ([`go.mod`](../../go.mod#L1-L15)):** Targets `go 1.26.8` with exactly four direct dependencies: `github.com/spf13/cobra`, `golang.org/x/sys` (seccomp/Landlock/rlimit syscalls), `golang.org/x/time` (token-bucket rate limiter), and `gopkg.in/yaml.v3`, plus two indirect Cobra dependencies (`mousetrap`, `pflag`).
- **Rust detector crate ([`detector/Cargo.toml`](../../detector/Cargo.toml#L1-L22)):** Rust `2024` edition depending on `ort` (`=2.0.0-rc.15`), `tokenizers`, `serde`, and `serde_json`, compiled with release stripping and thin LTO (`profile.release`).

## Build, install, and verification workflow

[`Makefile`](../../Makefile#L1-L44) defines the standard build and test entrypoints:

| Target | Command | Output / Purpose | Source |
| --- | --- | --- | --- |
| `make build` | `go build -trimpath -ldflags ... -o outpost ./cmd/outpost` | Builds `./outpost` injecting `internal/version.Version` (`2.0.0`) and git `Commit` | [Makefile#L1-L16](../../Makefile#L1-L16) |
| `make build-detector` | `cargo build --release --manifest-path detector/Cargo.toml` | Produces `detector/target/release/outpost-detector` | [Makefile#L18-L19](../../Makefile#L18-L19) |
| `make install` | `install -Dm755 ...` | Installs `outpost` (and `outpost-detector` if built) to `~/.local/bin` | [Makefile#L21-L23](../../Makefile#L21-L23) |
| `make test` | `go test -race -v ./...` | Runs all Go race-enabled suites | [Makefile#L25-L26](../../Makefile#L25-L26) |
| `make test-detector` | `cargo test --manifest-path detector/Cargo.toml` | Runs Rust unit tests in `detector/src/main.rs` | [Makefile#L28-L29](../../Makefile#L28-L29) |
| `make vet` | `go vet ./...` | Static analysis (verify cross-platform stubs with `GOOS=darwin GOARCH=arm64 go vet ./...`) | [Makefile#L31-L32](../../Makefile#L31-L32) |

When verifying changes to Rust inference code, also run `cargo clippy --manifest-path detector/Cargo.toml --no-deps -- -D warnings`. When testing configuration changes, validate with `./outpost audit-config --strict -c internal/config/outpost.example.yaml`.

## Testing kernel containment and full-daemon security

- **In-sandbox `TestMain` shims:** Both [`internal/sandbox/sandbox_linux_test.go#L23-L37`](../../internal/sandbox/sandbox_linux_test.go#L23-L37) and [`internal/daemon/security_bench_test.go#L31-L42`](../../internal/daemon/security_bench_test.go#L31-L42) intercept `os.Args[1] == "__sandbox-exec"` so the `go test` binary itself mounts cleanly at `/.outpost-exec` inside `bwrap` without requiring a prebuilt `./outpost` binary. Kernel sandbox tests skip gracefully if `bwrap` user namespaces or `python3` are unavailable on the runner.
- **Subsystem coverage:** Unit tests exercise canonicalization, policy `max_tier`/glob ordering ([`policy_test.go#L38-L84`](../../internal/interceptor/policy_test.go#L38-L84)), Vault round-trips and HKDF domain separation ([`vault_test.go#L10-L85`](../../internal/secrets/vault_test.go#L10-L85)), TOFU pins, rate-limit pruning, TOTP replay rejection, SafeDialer/stdio/OAuth transports, and detector timeouts, while `security_bench_test.go` verifies the full daemon against exploit and benign developer corpora and Rust unit tests verify ONNX windowing, pooling, and softmax edge cases ([`detector/src/main.rs#L622-L676`](../../detector/src/main.rs#L622-L676)).

## Architecture extension seams

- **Pipeline interceptors ([`interceptor/pipeline.go#L12-L100`](../../internal/interceptor/pipeline.go#L12-L100), [`daemon/daemon.go#L206-L221`](../../internal/daemon/daemon.go#L206-L221)):** Implement `Name()`, `OnRequest()`, and `OnResponse()`. In [`daemon.New`](../../internal/daemon/daemon.go#L209-L217), seven stages register in order (`ratelimit` -> `policy` -> `arg_inspector` -> `taint` -> `session_fsm` -> `dlp` -> `sanitizer`). `RunRequest` runs forward enforcing precedence `Deny > Suspend > Mutate > Allow`, while `RunResponse` executes in reverse registration order (onion model) composing `Mutate` transformations and short-circuiting on `Deny`.
- **Transport, Sandbox, and Control seams:** Implement `UpstreamTransport` for new wire drivers, `SandboxHook` for OS-specific confinement (`sandbox_other.go` preserves non-Linux builds), and `control.Controller` for new admin APIs without coupling `internal/control` to `internal/daemon`.

## See also

- [Architecture overview](../architecture/overview.md) — package layering and control boundaries.
- [Configuration reference](configuration.md) — `outpost.yaml` schema for local testing.
