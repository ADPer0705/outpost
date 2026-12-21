---
type: how-to
title: Installation and releases
description: Install Outpost from a SHA-256-verified GitHub release or build from source, optionally with the systemd user service.
tags: [guide, installation, releases, systemd]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-10066bffec1f610f3650c047
    resource: repo://deploy/install.sh
  - id: openwiki-source-8d0ba39c37b2b73f1236a919
    resource: repo://deploy/systemd/outpost.service
  - id: openwiki-source-a8910515ddd14810ad43f5c1
    resource: repo://internal/config/config.go
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Installation and releases

Outpost ships as **one binary** (`outpost`, pure Go, `CGO_ENABLED=0`) with the web UI embedded. There is no separate detector binary — semantic detection runs in-process. Linux only: Bubblewrap, Landlock, seccomp, and Unix control sockets are platform requirements.

## Requirements

| Need | Notes |
|---|---|
| Linux (amd64 prebuilt releases) | Required for `bwrap`, Landlock, seccomp, UDS control socket |
| Go 1.26+ | Only to build from source |
| Node.js 22+ | Only to build the embedded Web UI from source (`make build`) |
| `bwrap` (bubblewrap) | Required for upstreams with `sandbox.enabled: true` |
| `curl`, `tar`, `sha256sum` | Release installer dependencies |

## Recommended: release installer

```bash
curl -fsSL https://raw.githubusercontent.com/ADPer0705/outpost/main/deploy/install.sh | sh
```

This downloads the latest GitHub release (pin one with `OUTPOST_VERSION=v2.3.0`), verifies its SHA-256 against `SHA256SUMS`, and installs to `~/.local/bin` (override with `INSTALL_DIR`). Add `--with-systemd` to also install the user service unit into `~/.config/systemd/user`.

## Build from source

```bash
make install        # build-ui (npm) + pure-Go build + install to ~/.local/bin
make build          # writes ./outpost with ldflags version/commit
make service-install # install + systemd user unit, then daemon-reload
outpost version     # verify the injected version/commit
```

`make build` runs `npm --prefix web ci` and the Vite build first, so Node.js is needed for a full build; the resulting binary embeds `web/dist`. (A bare `go build ./...` also works and serves a fallback UI page.)

## Run it as a user service

```bash
systemctl --user enable --now outpost.service
systemctl --user reload outpost.service   # ExecReload sends SIGHUP — config/vault hot reload
outpost status                            # confirm via the control socket
```

The unit sets `UMask=0077`, `Restart=on-failure`, a 15 s stop timeout, and keeps `NoNewPrivileges=no` because Bubblewrap needs user/mount namespaces. On headless hosts, `loginctl enable-linger "$USER"` keeps the user service alive after logout.

## Release artifacts

`make release-tarball` produces `dist/outpost-v2.3.0-linux-amd64.tar.gz` plus `dist/SHA256SUMS`, containing the binary, the systemd unit, `README.md`, and `LICENSE`. The default listener is `127.0.0.1:30000`; the daemon binds before starting eager upstreams and logs a `listening` lifecycle event.

## Upgrade notes

- `outpost init --force` overwrites config/keys/vault and breaks audit-verification continuity with logs signed by the old key — never use it as an upgrade path.
- Config changes that move listeners, the TOFU store, the detector, or audit/vault paths require a daemon restart; see [Operations and reloads](operations-and-reloads.md).
- Optional semantic detection needs model weights: `outpost model pull` (~30 MB `potion-base-8M`, SHA-256-verified), then enable it in config. Without weights the detector runs heuristic-only or escalates per `fail_mode`.
