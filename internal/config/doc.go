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
//   - internal/staticaudit inspects [Config] pre-boot for insecure settings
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
//   - Non-nil map normalization: [Load] initializes nil `Upstreams` and
//     `Policies` maps to empty maps so callers can index or range safely.
//   - Closure-based hot reload: `internal/daemon` swaps the active `*Config`
//     under an `RWMutex` on `outpost reload` (`POST /v1/reload` / `SIGHUP`) and
//     passes a `func() *Config` provider into runtime pipeline stages so
//     settings update live without reconstructing interceptors.
//   - Atomic writes & credential separation: [Save] writes `<path>.tmp`
//     (`0600`) inside a `0700` directory and atomically replaces the target via
//     `os.Rename`. Secrets must not be stored in plaintext in `outpost.yaml`;
//     use `secret://<name>` references resolved by `internal/secrets.Vault` and
//     checked by `internal/staticaudit`.
package config
