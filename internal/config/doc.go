// Package config defines the YAML configuration schema, path expansion,
// loader, atomic writer, and starter config generator for Outpost
// (outpost.yaml).
//
// # Architecture role
//
// config is a leaf package with no internal Outpost dependencies (only
// gopkg.in/yaml.v3 and the Go standard library). It provides the shared
// schema consumed across the codebase:
//
//   - internal/daemon and internal/cli (init, client, policy, secret, tofu,
//     doctor, audit, preflight) load, save, and resolve XDG paths via
//     [DefaultConfigPath], [DefaultDataDir], and [DefaultSocketPath]
//   - internal/ingress reads server listener, host/origin, body limit, and
//     session requirements
//   - internal/interceptor evaluates client auth mappings and [PolicyProfile]
//     rules with optional max_tier caps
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
//     [SandboxConfig.Seccomp], [SandboxConfig.Landlock]) use *bool rather
//     than plain bool so an omitted YAML field defaults to true via [BoolVal]
//     while still allowing an explicit false opt-out. Toggles whose zero value
//     is false when omitted in YAML (such as [SecurityConfig.StrictAuditBoot]
//     or [HITLConfig.NotifyDesktop]) or required explicitly (such as
//     [SandboxConfig.Enabled]) use plain bool.
//   - Minimal hardened starter config: [DefaultConfig] initializes no
//     pre-seeded upstreams, a deny-by-default dev-standard policy profile with
//     no rules, StrictAuditBoot enabled, and default-on runtime protections.
//   - Lazy path expansion: [Load] keeps ~/... and $VAR expressions unexpanded
//     so [Save] round-trips portable paths back to outpost.yaml without baking
//     host-specific home directories into the file. Consumers call
//     [ExpandPath] at point of use.
//   - Strict decoding, map normalization & validation: [Load] rejects empty
//     paths, unknown or duplicate YAML keys (KnownFields), and trailing YAML
//     documents, initializes nil Upstreams and Policies maps, and runs
//     [Config.Validate] (leaving security-severity policy audits to
//     internal/preflight).
//   - Closure-based hot reload: internal/daemon swaps the active *Config under
//     an RWMutex on outpost reload (POST /v1/reload / SIGHUP) and passes a
//     func() *Config provider into runtime pipeline stages so settings update
//     live without reconstructing interceptors.
//   - Durable atomic writes, locking & credential separation: [Save] checks
//     cfg via [Config.Validate], writes a 0600 temp file inside a 0700
//     directory, calls Sync() before Close(), atomically replaces the target
//     via os.Rename, and best-effort syncs the parent directory. Concurrent
//     edits use [WithLock]. Secrets belong in internal/secrets.Vault
//     (secret://<name>).
package config
