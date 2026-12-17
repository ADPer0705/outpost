// Package sandbox augments Bubblewrap (`bwrap`) stdio upstreams on Linux with
// seccomp-BPF syscall filtering, Landlock VFS confinement, resource limits
// (`RLIMIT_CORE`, `RLIMIT_NOFILE`, `RLIMIT_AS`), and a host-side Unix-socket
// domain-allowlisted egress proxy inside `--unshare-net`.
//
// # Architecture role
//
// [Manager] (`manager.go`) and [RunShim] (`shim.go`) coordinate host-side
// sandbox setup and in-sandbox enforcement across the proxy:
//   - `internal/daemon`: constructs one [Manager] via [NewManager] with
//     [audit.Logger] and attaches it via `SetSandboxHook` to
//     `transport.StdioTransport` when [config.SandboxConfig.Enabled] is true.
//   - `internal/transport`: `StdioTransport.Start` invokes
//     [Manager.PrepareCommand], passes `extraBwrapArgs`, `extraFiles`, and
//     `wrapCmd` into `bwrap`, and calls `cleanup` on exit or start failure.
//     Internally, [EgressProxy] reuses [transport.NewSafeDialer] for SSRF and
//     DNS-rebinding IP pinning.
//   - `internal/cli`: hidden subcommand `outpost __sandbox-exec` invokes
//     [RunShim]; `outpost doctor` probes kernel support via
//     [LandlockABIVersion].
//   - `internal/audit` & `internal/config`: denied egress attempts are recorded
//     via [audit.Logger.Record]; policy settings come from
//     [config.UpstreamConfig] (`Sandbox` and `AllowLoopback`).
//
// # Defense-in-depth layers & network modes
//
// Inside `bwrap`'s PID/IPC/UTS/mount namespaces (`--cap-drop ALL`,
// `--die-with-parent`), sandboxed `stdio` upstreams receive four additional
// kernel and network controls:
//  1. Seccomp-BPF (`--seccomp <fd>` via `ExtraFiles` pipe, `seccomp.go`):
//     [BuildSeccompBPF] / [NewSeccompPipe] verify `AUDIT_ARCH`, kill x32 ABI
//     syscalls on `amd64`, and return `EPERM` on 20 dangerous kernel/escape
//     syscalls and `socket(AF_PACKET, ...)`.
//  2. Landlock VFS (`landlock.go`): [ApplyLandlock] confines reads/executes to
//     `/proc`, `/dev`, `/home`, [ContainerShimPath], [ContainerEgressSockPath],
//     and configured `ROBinds`, and confines writes/creates/removes (plus
//     `REFER` on ABI >= 2 and `TRUNCATE` on ABI >= 3 across writable
//     directories and character devices such as `/dev/null`) to `/tmp`,
//     `/dev/null`, and `RWBinds`.
//  3. Resource limits (`shim.go`): [RunShim] disables core dumps
//     (`RLIMIT_CORE = 0`) and enforces optional `MemoryMaxMB` (`RLIMIT_AS`) and
//     `MaxOpenFiles` (`RLIMIT_NOFILE`), clamped to any tighter hard limit.
//  4. UDS egress proxy (`egress_proxy.go`): [StartEgressProxy] binds a `0o600`
//     Unix socket inside an atomic `0o700` temp dir and mounts it at
//     [ContainerEgressSockPath] inside `--unshare-net`. It caps proxy request
//     headers at 64 KiB (`431`), disables HTTP redirects, enforces effective
//     `Host` vs. `URL.Host` port consistency, enforces domain and port
//     allowlists across both `HTTP` and `CONNECT`, strips hop-by-hop headers,
//     tracks/closes active tunnels on [EgressProxy.Close], and uses
//     [RunShim]'s loopback TCP bridge (`127.0.0.1:0`, replacing pre-existing
//     proxy/no-proxy env vars).
//
// `Sandbox` network postures:
//   - `Network: false`: `bwrap` runs with `--unshare-net` and no proxy (fully
//     air-gapped).
//   - `Network: true` with non-empty `AllowedDomains`: `bwrap` still runs with
//     `--unshare-net`, routing HTTP/`CONNECT` traffic through [EgressProxy]
//     (exact host match or `*.domain` subdomain match with optional `:port`;
//     `*.example.com` does not match bare `example.com`).
//   - `Network: true` with empty `AllowedDomains`: host network without
//     `--unshare-net` (flagged by `internal/preflight` for interpreter tools).
//
// # Platform & contributor notes
//
// Outpost currently targets Linux only (`manager.go`, `shim.go`, `seccomp.go`,
// and `landlock.go` carry `//go:build linux`; shared constants and helpers live
// in `sandbox.go`, and [EgressProxy] lives in `egress_proxy.go`).
// [Manager.PrepareCommand] fails closed if Landlock, egress proxying, or
// rlimits are requested while `shimExe` is empty, returning an idempotent
// LIFO cleanup callback.
//
// `RLIMIT_AS` + Go shim caveat: when `egressSock` is empty, [RunShim] replaces
// itself via `syscall.Exec`; when `egressSock` is non-empty, the Go shim stays
// resident as the loopback-to-UDS bridge parent, so small `MemoryMaxMB` values
// must leave headroom for Go runtime virtual address space reservation.
package sandbox
