// Package config defines the YAML configuration schema, path expansion,
// loader, atomic writer, and starter config generator for Outpost
// (`outpost.yaml`).
//
// # Architecture role
//
// config is a leaf package with no internal Outpost dependencies (only
// gopkg.in/yaml.v3 and the Go standard library). It provides the shared
// schema consumed across the codebase:
//   - internal/daemon & internal/cli (`init`, `client`, `policy`, `secret`,
//     `tofu`, `doctor`, `audit`, `audit-config`) load, save, and expand paths
//   - internal/ingress reads server listener, host/origin, body limit, and
//     session requirements
//   - internal/interceptor evaluates client auth mappings and [PolicyProfile]
//     rules with optional `max_tier` caps
//   - internal/preflight inspects [Config] pre-boot for insecure settings
//   - internal/supervisor, internal/transport, internal/sandbox, and
//     internal/broker consume [UpstreamConfig], [TLSConfig], [OAuthConfig],
//     [SandboxConfig], and [LifecycleConfig]
//   - internal/compiler, internal/discovery, and internal/multiplexer read
//     upstream trust/sensitivity lattice labels and sandbox network posture
//   - internal/dlp, internal/taint, internal/session, internal/detector,
//     internal/hitl, and internal/ratelimit read [SecurityConfig] subsections
//
// # Design choices & conventions
//
//   - Fail-safe tri-state booleans (*bool): Optional security toggles
//     ([TOFUConfig.Enabled], [DLPConfig.Enabled], [TaintConfig.Enabled],
//     [RateLimitConfig.Enabled], [AuditSignConfig.Enabled],
//     [SandboxConfig.Seccomp], [SandboxConfig.Landlock]) use `*bool` rather than
//     plain `bool` so an omitted YAML field can default to `true` via [BoolVal]
//     while still allowing an explicit `false` opt-out. Toggles whose zero
//     value is intentionally `false` (such as [SecurityConfig.StrictAuditBoot]
//     or [HITLConfig.NotifyDesktop]) or required explicitly (such as
//     [SandboxConfig.Enabled]) use plain `bool`.
//   - Lazy path expansion: [Load] keeps `~/...` and `$VAR` expressions unexpanded
//     so [Save] round-trips portable paths back to `outpost.yaml` without
//     baking host-specific home directories into the file. Consumers call
//     [ExpandPath] at point of use.
//   - Strict decoding, map normalization & validation: [Load] rejects unknown
//     and duplicate YAML keys (`KnownFields`), initializes nil `Upstreams` and
//     `Policies` maps to empty maps, and runs [Config.Validate] to catch
//     structural, enum, duration, and client cross-reference errors at boot and
//     reload (leaving security-severity policy audits to `internal/preflight`).
//   - Closure-based hot reload: `internal/daemon` swaps the active `*Config`
//     under an `RWMutex` on `outpost reload` (`POST /v1/reload` / `SIGHUP`) and
//     passes a `func() *Config` provider into runtime pipeline stages so
//     settings update live without reconstructing interceptors.
//   - Durable atomic writes, runtime socket & credential separation: [Save]
//     writes a `0600` temp file inside a `0700` directory, calls `Sync()` to
//     flush contents to disk before `Close()`, and atomically replaces the
//     target via `os.Rename`. [DefaultSocketPath] uses `XDG_RUNTIME_DIR` only
//     when it is an absolute path. Secrets must not be stored in plaintext in
//     `outpost.yaml`; use `secret://<name>` references resolved by
//     `internal/secrets.Vault` and checked by `internal/preflight`.
package config
