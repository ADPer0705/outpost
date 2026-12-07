---
type: guide
title: Installation and Releases
description: Installing, verifying, upgrading, and distributing Outpost v2.1.0 via the GitHub Release installer, verified linux/amd64 tarballs, systemd user units, ONNX model pulls, and source builds.
tags:
  - installation
  - releases
  - systemd
  - build
  - models
  - sha256
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:27:03.711Z
sources:
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-8d0ba39c37b2b73f1236a919
    resource: repo://deploy/systemd/outpost.service
  - id: openwiki-source-ac119c0855d1d563e7d08e04
    resource: repo://internal/cli/models.go
  - id: openwiki-source-d7020a16bee4dd2b35383c30
    resource: repo://internal/version/version.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-f67ccd6238b9d912c309c7c5
    resource: repo://scripts/install.sh
generated: { by: "antigravity", at: "2026-12-07T06:27:03.711Z" }
---

# Installation and Releases

Outpost v2.1.0 ships prebuilt `linux/amd64` binaries (`outpost` and `outpost-detector`) via GitHub Releases alongside an automated SHA-256-verified shell installer ([`scripts/install.sh`](../../scripts/install.sh)) and reproducible source build targets ([`Makefile`](../../Makefile)).

## Host requirements

| Dependency | Requirement | Why it is needed |
| --- | --- | --- |
| **OS & Architecture** | Linux (`x86_64`/`amd64` for prebuilt releases) | Bubblewrap (`bwrap`), Landlock, seccomp-bpf, and Unix control sockets |
| **Bubblewrap** | `bwrap` in `PATH` | Required for any upstream with `sandbox.enabled: true` |
| **Tools** | `curl`, `tar`, `sha256sum`, `install` | Used by [`scripts/install.sh`](../../scripts/install.sh#L38-L41) |
| **Source toolchains** | Go `1.26+` (required), Rust `1.85+` (optional) | Only needed when compiling from source (`make build` / `make build-detector`) |

Run `outpost doctor` after installation to verify `bwrap` user namespace support, Landlock ABI version, file permissions, and ONNX detector readiness.

## 1. GitHub Release installer (`install.sh`)

The recommended install path fetches the latest GitHub Release (`ADPer0705/outpost`), verifies `SHA256SUMS`, and installs both `outpost` and `outpost-detector` into `~/.local/bin` ([`scripts/install.sh#L62-L100`](../../scripts/install.sh#L62-L100)):

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh
```

To also install the systemd user service unit (`~/.config/systemd/user/outpost.service`) and run `systemctl --user daemon-reload`:

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/scripts/install.sh | sh -s -- --with-systemd
```

### Installer flags & environment variables

| Option / Env Var | Default | Behavior | Source |
| --- | --- | --- | --- |
| `--with-systemd` | off | Installs `outpost.service` into `UNIT_DIR` (`~/.config/systemd/user`) and reloads systemd user daemon | [`install.sh#L11-L109`](../../scripts/install.sh#L11-L109) |
| `OUTPOST_VERSION` | latest GitHub release | Pins a release tag (accepts `v2.1.0` or `2.1.0`, normalizing `v` prefix) | [`install.sh#L62-L75`](../../scripts/install.sh#L62-L75) |
| `INSTALL_DIR` | `~/.local/bin` | Overrides binary installation path | [`install.sh#L5-L96`](../../scripts/install.sh#L5-L96) |

The installer fails immediately on non-Linux hosts or non-`x86_64`/`amd64` architectures before downloading anything ([`install.sh#L43-L60`](../../scripts/install.sh#L43-L60)).

## 2. Manual tarball installation & systemd unit

Each release publishes `outpost-v<VERSION>-linux-amd64.tar.gz` and `SHA256SUMS` containing five artifacts ([`Makefile#L25-L35`](../../Makefile#L25-L35)):
- `outpost` (static `CGO_ENABLED=0` Go binary)
- `outpost-detector` (stripped Rust ONNX worker)
- `outpost.service` (systemd user unit)
- `README.md` and `LICENSE`

[`deploy/systemd/outpost.service`](../../deploy/systemd/outpost.service#L1-L14) runs `%h/.local/bin/outpost serve`, reloads via `kill -HUP $MAINPID`, restarts on failure (`RestartSec=2s`), and keeps `NoNewPrivileges=no` so Bubblewrap user namespaces remain usable inside the service.

## 3. Building from source

```bash
git clone https://github.com/ADPer0705/outpost
cd outpost
make build-detector   # builds Rust ONNX worker -> detector/target/release/outpost-detector
make install          # builds ./outpost (CGO_ENABLED=0) and installs both binaries to ~/.local/bin/
```

Version metadata defaults to `2.1.0` in [`internal/version/version.go`](../../internal/version/version.go#L13-L34) and is overridden at link time by `Makefile` (`VERSION` and `COMMIT`).

## 4. Pulling ONNX detector models

After installing binaries and initializing config (`outpost init`), download pinned prompt-injection weights verified by SHA-256 and byte length ([`cli/models.go#L38-L153`](../../internal/cli/models.go#L38-L153)):

```bash
outpost models ls
outpost models pull --variant int8
```

## 5. Automated GitHub Release pipeline

Tagging a commit with `v*` triggers [`.github/workflows/release.yml`](../../.github/workflows/release.yml#L1-L45), which runs `go vet ./...`, race-enabled Go unit tests (`go test -race` excluding `/test/e2e`), `cargo test` for the Rust detector, builds `dist/outpost-v<VERSION>-linux-amd64.tar.gz` and `dist/SHA256SUMS`, verifies checksums, and creates the GitHub Release.

## See also

- [Quickstart](../quickstart.md) — initial setup (`outpost init`, `doctor`, `preflight --strict`, `serve`).
- [Operations guide](operations.md) — systemd lifecycle, `SIGHUP` reloads, and upgrades.
- [Development guide](development.md) — local builds, unit suites, and Tier-1/Tier-2 E2E tests.
