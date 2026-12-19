---
type: security
title: Sandbox, network, and runtime limits
description: Kernel sandboxing for stdio upstreams, SSRF-safe networking, supervisor lifecycle, and rate/loop/idempotency limits.
tags: [security, sandbox, bwrap, seccomp, landlock, ssrf, ratelimit]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-f981c06d813dd02807c2fcb4
    resource: repo://internal/ratelimit/doc.go
  - id: openwiki-source-0b0dcc88c22fd1852f98f9bf
    resource: repo://internal/sandbox/doc.go
  - id: openwiki-source-bfc70e51b76e7f69af95c2d2
    resource: repo://internal/supervisor/doc.go
  - id: openwiki-source-9693720961e4c362f4126aa3
    resource: repo://internal/transport/dialer.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Sandbox, network, and runtime limits

Stdio upstreams are arbitrary local programs; assume a compromised one is hostile. Outpost wraps them in kernel-enforced isolation, routes their only permitted network path through an allowlisting proxy, applies the same SSRF discipline to remote upstreams, supervises lifecycles, and bounds request rates. Errors: `-32014` (rate/loop), `-32015` (unsolicited upstream RPC).

## Kernel sandbox (`sandbox.enabled`, stdio only)

Inside Bubblewrap namespaces (PID/IPC/UTS/mount, `--cap-drop ALL`, `--die-with-parent`, `--unshare-net` unless host networking is explicitly configured), four more layers apply:

1. **Seccomp-BPF** — AUDIT_ARCH verified; x32 syscalls killed on amd64; 20 dangerous kernel/escape syscalls and `socket(AF_PACKET,…)` return `EPERM`. Delivered via an `ExtraFiles` pipe (`--seccomp <fd>`). Default on (`*bool`).
2. **Landlock VFS** — reads/executes confined to `/proc`, `/dev`, `/home`, the shim/egress paths, and `ro_binds`; writes confined to `/tmp`, `/dev/null`, and `rw_binds` (ABI≥2 adds `REFER`, ABI≥3 `TRUNCATE`). Activates when the kernel supports it.
3. **Resource limits** (in the `__sandbox-exec` shim) — `RLIMIT_CORE=0` always; `memory_max_mb` (`RLIMIT_AS`) and `max_open_files` (`RLIMIT_NOFILE`) when configured, clamped to hard limits. Caveat: with an egress socket the Go shim stays resident as the loopback→UDS bridge, so very small `memory_max_mb` values must leave headroom for the Go runtime.
4. **Fail-closed preparation** — `Manager.PrepareCommand` refuses to launch if Landlock/egress/rlimits are requested but the shim executable is missing.

Linux-only (`//go:build linux` files); `outpost doctor` probes `bwrap` presence and Landlock ABI.

## Network postures

| Posture | Behavior |
|---|---|
| `network: false` | `--unshare-net`, no proxy — fully air-gapped |
| `network: true` + `allowed_domains` | Still `--unshare-net`; HTTP/`CONNECT` via the host-side UDS egress proxy (exact host or `*.domain` subdomain — `*.example.com` does **not** match bare `example.com` — optional `:port`) |
| `network: true`, empty domains | Host network, no proxy — flagged by preflight for interpreter/shell upstreams (toxic combo) |

The egress proxy binds a `0600` UDS in a `0700` temp dir, caps request headers at 64 KiB (`431`), disables redirects, enforces effective-Host vs URL port consistency, strips hop-by-hop headers, dials through the SafeDialer, and audits denied attempts. The in-sandbox shim bridges `127.0.0.1:0` TCP to that socket, replacing proxy env vars.

## SSRF-safe dialing and TLS (`internal/transport`)

`SafeDialer` (shared by HTTP upstreams, the OAuth broker, and the egress proxy) resolves DNS **once per connection**, validates *every* answer, and dials the pinned IP — defeating TOCTOU rebinding. Blocked unless `allow_loopback`: loopback/`localhost`/`*.localhost`, RFC1918, ULA, CGNAT `100.64.0.0/10`, link-local/metadata `169.254.0.0/16`, `metadata.google.internal`/`metadata.goog` (trailing dots and IPv6 zones handled), multicast, unspecified. No proxy-env inheritance. TLS is 1.2+ with optional custom CA and mTLS client certs; cross-origin redirects strip `Authorization`, `Cookie`, `Proxy-Authorization`, `Mcp-Session-Id`, and configured headers. Frames cap at 10 MiB.

## Supervisor lifecycle

States `STOPPED→CONNECTING→HEALTHY` (`DEGRADED`/`FAILED` on trouble). `eager` starts at boot; `on_demand` starts on first use (concurrent callers coalesce onto the in-flight launch) and idle-reaps on a 15 s ticker after `idle_timeout`. Unexpected exits back off exponentially (500 ms ×2^(n−1), cap 10 s) and circuit-break to `FAILED` after `max_restarts` (5) within `restart_window` (1m) until an operator restarts. `secret://` env/headers resolve at launch, keeping plaintext out of static config.

## Rate limits, loop breaker, idempotency (`-32014`)

Config `security.rate_limit` (all read per call): `enabled` (true), `requests_per_sec` (20), `burst` (40), `loop_threshold` (3), `loop_window` (10s), `idempotency_ttl` (60s).

1. **Token bucket** per `(client, upstream, tool)`, max 4096 buckets with oldest-first eviction. Checked *before* idempotency so cached keys cannot flood the pipeline. Non-finite/non-positive rates fall back to defaults.
2. **Idempotency replay** — `TIER_1_WRITE`+ calls with `X-Idempotency-Key`: same key + same canonical-argument hash replays the stored (already-scrubbed) response; same key + *different* args denies `-32602`. Cache ≤2048 entries.
3. **Loop breaker** — identical canonical arguments ≥ threshold times inside the window deny `-32014` (≤8192 tracked keys, expiry-swept).

Non-`tools/call` and disabled configs pass through. Finally, **unsolicited upstream-initiated RPCs** (sampling, elicitation, anything non-response) are rejected with `-32015` in the multiplexer — upstreams can only answer, never ask.
