// Package sandbox augments Bubblewrap (`bwrap`) stdio upstreams on Linux with
// seccomp-BPF syscall filtering, Landlock VFS confinement, resource limits
// (`RLIMIT_CORE`, `RLIMIT_NOFILE`, `RLIMIT_AS`), and a host-side Unix-socket
// domain-allowlisted egress proxy inside `--unshare-net`.
//
// # Architecture role
//
// [Manager] and [RunShim] coordinate host-side sandbox setup and in-sandbox
// enforcement across the proxy:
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
//  1. Seccomp-BPF (`--seccomp <fd>` via `ExtraFiles` pipe): [BuildSeccompBPF] /
//     [NewSeccompPipe] verify `AUDIT_ARCH` and return `EPERM` on dangerous
//     kernel/escape syscalls and `socket(AF_PACKET, ...)`.
//  2. Landlock VFS: [ApplyLandlock] confines reads/executes to `/proc`, `/dev`,
//     `/home`, [ContainerShimPath], [ContainerEgressSockPath], and configured
//     `ROBinds`, and confines writes/creates/truncates to `/tmp`, `/dev/null`,
//     and `RWBinds` (when [LandlockABIVersion] > 0).
//  3. Resource limits: [RunShim] disables core dumps (`RLIMIT_CORE = 0`) and
//     enforces optional `MemoryMaxMB` (`RLIMIT_AS`) and `MaxOpenFiles`
//     (`RLIMIT_NOFILE`).
//  4. UDS egress proxy: [StartEgressProxy] listens on a host Unix socket
//     bind-mounted at [ContainerEgressSockPath] inside `--unshare-net`; [RunShim]
//     starts a local `127.0.0.1:0` loopback TCP bridge and injects
//     `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`.
//
// `Sandbox` network postures:
//   - `Network: false`: `bwrap` runs with `--unshare-net` and no proxy (fully
//     air-gapped).
//   - `Network: true` with non-empty `AllowedDomains`: `bwrap` still runs with
//     `--unshare-net`, routing HTTP/`CONNECT` traffic through [EgressProxy]
//     (exact host match or `*.domain` subdomain match; `*.example.com` does not
//     match bare `example.com`).
//   - `Network: true` with empty `AllowedDomains`: host network without
//     `--unshare-net` (flagged by `internal/preflight` for interpreter tools).
//
// # Concurrency, platform, and contributor notes
//
// Non-Linux platforms compile `sandbox_other.go` stubs ([LandlockABIVersion]
// returns 0; [Manager.PrepareCommand] and [RunShim] return unsupported
// errors), while [EgressProxy] builds cross-platform.
//
// `RLIMIT_AS` + Go shim caveat: when `egressSock` is empty, [RunShim] replaces
// itself via `syscall.Exec`; when `egressSock` is non-empty, the Go shim stays
// resident as the loopback-to-UDS bridge parent, so small `MemoryMaxMB` values
// must leave headroom for Go runtime virtual address space reservation.
package sandbox
