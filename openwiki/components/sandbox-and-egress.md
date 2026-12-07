---
type: component
title: Kernel Sandbox and Egress Proxy
description: Linux Bubblewrap containerization, classic seccomp-bpf syscall filtering, Landlock VFS confinement, resource limits, domain-allowlisted UDS egress proxy, and non-Linux stubs.
tags: [sandbox, bwrap, seccomp, landlock, egress-proxy, rlimit, linux]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-07T06:24:39.763Z
sources:
  - id: openwiki-source-ab272a1491562d4040ec6a11
    resource: repo://internal/cli/sandbox.go
  - id: openwiki-source-6ae57f54e129dbd55b7d47f7
    resource: repo://internal/sandbox/egress_proxy.go
  - id: openwiki-source-d7c7295d7cd9e629f7379ee5
    resource: repo://internal/sandbox/landlock_linux.go
  - id: openwiki-source-4d84c09c202bb14e98099d44
    resource: repo://internal/sandbox/manager.go
  - id: openwiki-source-71c60c97bd8ddbabffb64179
    resource: repo://internal/sandbox/sandbox_linux_test.go
  - id: openwiki-source-29a709140bf3cdedce4cefb2
    resource: repo://internal/sandbox/sandbox_other.go
  - id: openwiki-source-4a08d2493455a5b50b3738fe
    resource: repo://internal/sandbox/seccomp_linux.go
generated: { by: "antigravity", at: "2026-12-03T06:34:42.962Z" }
---

# Kernel Sandbox and Egress Proxy

`internal/sandbox` composes Linux kernel isolation layers around `stdio` MCP upstreams spawned via [`transport.StdioTransport`](transport.md). When `sandbox.enabled` is true, [`sandbox.Manager`](../../internal/sandbox/manager.go#L44-L195) attaches seccomp-bpf filters directly to Bubblewrap (`bwrap`), mounts a local Unix-socket egress proxy inside `--unshare-net` namespaces, and bind-mounts the `outpost` binary as [`/.outpost-exec`](../../internal/cli/sandbox.go#L19-L41) to apply resource limits, Landlock VFS rules, and loopback proxy bridging before executing the upstream binary.

## 1. Command composition & in-sandbox shim (`manager.go`)

[`Manager.PrepareCommand`](../../internal/sandbox/manager.go#L88-L195) implements [`transport.SandboxHook`](transport.md):

1. **Seccomp-BPF via FD 3 ([`manager.go#L112-L120`](../../internal/sandbox/manager.go#L112-L120)):** When `sandbox.seccomp` (default `true` via `BoolVal`) is enabled, compiles the BPF filter into an OS pipe via [`NewSeccompPipe`](../../internal/sandbox/seccomp_linux.go#L157-L185) and appends `--seccomp 3` + `ExtraFiles` so `bwrap` applies seccomp immediately before `execve`.
2. **UDS Egress Proxy bind ([`manager.go#L123-L135`](../../internal/sandbox/manager.go#L123-L135)):** When `sandbox.network` is `true` and `sandbox.allowed_domains` is non-empty, starts a host-side [`EgressProxy`](../../internal/sandbox/egress_proxy.go#L37-L118) and bind-mounts its `0600` Unix socket read-only to `/.outpost-egress.sock` (`ContainerEgressSockPath`). `StdioTransport` always passes `--unshare-net` when `allowed_domains` is non-empty, forcing all outbound traffic through this socket.
3. **In-sandbox shim ([`manager.go#L137-L192`](../../internal/sandbox/manager.go#L137-L192)):** Whenever Landlock (`LandlockABIVersion() > 0`), the egress proxy, or resource caps (`memory_max_mb`, `max_open_files`) are active, bind-mounts `m.shimExe` to `/.outpost-exec` and wraps the target entrypoint as `/.outpost-exec __sandbox-exec ... -- <cmd> <args>`.

[`RunShim`](../../internal/sandbox/manager.go#L214-L276) executes inside the Bubblewrap namespace, locks the OS thread, applies limits (`RLIMIT_CORE = 0`, optional `RLIMIT_NOFILE`, optional `RLIMIT_AS`), applies Landlock, and either launches [`runWithLocalEgressBridge`](../../internal/sandbox/manager.go#L288-L380) (listening on `127.0.0.1:0`, forwarding connections over `/.outpost-egress.sock` with `closeWrite` half-close propagation, and exporting `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables) or replaces itself via `syscall.Exec`.

## 2. Seccomp-BPF syscall filter (`seccomp_linux.go`)

[`BuildSeccompBPF`](../../internal/sandbox/seccomp_linux.go#L80-L155) generates a classic BPF bytecode program matching the host audit architecture (`x86_64` `0xc000003e` or `aarch64` `0xc00000b7`, failing with `SECCOMP_RET_KILL_PROCESS` on mismatch) and returning `EPERM` (`seccompRetErrno | EPERM`) for:
- Privilege/escape/kernel-surface syscalls in [`blockedSyscallNumbers`](../../internal/sandbox/seccomp_linux.go#L45-L78): `ptrace`, `mount`, `umount2`, `pivot_root`, `bpf`, `userfaultfd`, `kexec_load`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `init_module`, `finit_module`, and `io_uring_setup`.
- Raw packet sockets: `socket(AF_PACKET, ...)` (`seccomp_data.args[0] == AF_PACKET`, [`seccomp_linux.go#L126-L143`](../../internal/sandbox/seccomp_linux.go#L126-L143)).

## 3. Landlock VFS confinement (`landlock_linux.go`)

[`LandlockABIVersion`](../../internal/sandbox/landlock_linux.go#L25-L33) probes `SYS_LANDLOCK_CREATE_RULESET` (`LANDLOCK_CREATE_RULESET_VERSION`), returning `0` on older kernels. [`ApplyLandlock`](../../internal/sandbox/landlock_linux.go#L41-L117) then enforces unprivileged VFS access control across all OS threads (`AllThreadsSyscall` with `LockOSThread` fallback on kernels returning `EOPNOTSUPP`/`ENOTSUP`):
- Grants read+execute (`LANDLOCK_ACCESS_FS_EXECUTE | READ_FILE | READ_DIR`) to `ro_binds` plus `/proc`, `/dev`, `/home`, `/.outpost-exec`, and `/.outpost-egress.sock`.
- Grants read+write (`WRITE_FILE`, `MAKE_*`, `REMOVE_*`, plus `TRUNCATE` when ABI `>= 3`) strictly to `rw_binds`, `/tmp`, and `/dev/null` ([`addPathRule`](../../internal/sandbox/landlock_linux.go#L119-L170) trims directory-only flags on non-directory nodes).

Kernel containment—blocking `ptrace` with `EPERM`, denying writes outside `rw_binds`, blocking direct metadata TCP inside `--unshare-net`, allowing configured domains via proxy, and rejecting unapproved domains (`403`)—is tested end-to-end in [`sandbox_linux_test.go`](../../internal/sandbox/sandbox_linux_test.go).

## 4. UDS NetNS Egress Proxy (`egress_proxy.go`)

[`EgressProxy`](../../internal/sandbox/egress_proxy.go#L37-L348) accepts `CONNECT` tunnels and plain HTTP proxy requests over its `0600` Unix socket (`outpost-egress-<sanitized_upstream>-*/egress.sock`):

1. **Domain allowlisting ([`isDomainAllowed`](../../internal/sandbox/egress_proxy.go#L465-L504)):** Matches lowercase targets case-insensitively against exact entries or wildcard suffix patterns (`*.example.com`, requiring `len(h) > len(suffix)`), and disables plain HTTP redirects (`http.ErrUseLastResponse`) so allowlisted endpoints cannot redirect to disallowed domains.
2. **Audit on denial ([`recordDeny`](../../internal/sandbox/egress_proxy.go#L514-L532)):** Unlisted destinations receive `HTTP 403 Forbidden` and emit an audit event with `ClientID: "sandbox:" + upstream`, `Method: "egress/connect"`, and `Verdict: "DENY"`.
3. **SSRF-pinned dialing ([`egress_proxy.go#L91-L94`](../../internal/sandbox/egress_proxy.go#L91-L94), [`#L250-L345`](../../internal/sandbox/egress_proxy.go#L250-L345)):** All allowed upstream connections dial through [`transport.SafeDialer`](transport.md) (`NewSafeDialer(allowLoopback)`), blocking DNS rebinding to private, link-local, or cloud metadata IPs even for an allowlisted domain. `CONNECT` tunnels propagate TCP half-closes via [`closeWrite`](../../internal/sandbox/egress_proxy.go#L403-L409).

## Non-Linux build stubs (`sandbox_other.go`)

Compiled under `//go:build !linux`, [`sandbox_other.go`](../../internal/sandbox/sandbox_other.go#L1-L60) keeps cross-platform builds clean (`GOOS=darwin go vet ./...`) by exposing identical constants, `LandlockABIVersion() == 0`, and `Manager`/`RunShim` stubs returning explicit unsupported errors when sandboxed execution is requested outside Linux.

## See also

- [Transport](transport.md) — `StdioTransport` Bubblewrap invocation, `SafeDialer`, and `cmd.Env` secret injection.
- [Configuration guide](../guides/configuration.md) — `sandbox` fields (`seccomp`, `landlock`, `allowed_domains`, limits).
- [CLI reference](../reference/cli.md) — `outpost doctor` and hidden `__sandbox-exec`.
