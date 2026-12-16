// Package preflight implements Outpost's pre-boot static security analyzer
// for `outpost.yaml` ([CheckConfig]) and external `mcp.json` client configs
// ([CheckMCPJSON]).
//
// Unlike internal/audit (which records runtime tamper-evident JSONL audit
// logs), preflight performs pure static configuration checks before spawning
// any upstream MCP servers.
//
// # Architecture role
//
// preflight is a Layer-1 package whose only internal Outpost dependencies are
// internal/config (`Config`, `AcceptedRiskConfig`, `BoolVal`, `ExpandPath`) and
// internal/secrets (`SecretPrefix`, `ValidateName`, `IsReservedName`); all
// other imports are from the Go standard library. It is used across Outpost by:
//   - internal/daemon (`New`, `Reload`): invokes [CheckConfig] when
//     `security.strict_audit_boot` is enabled and aborts if [HasCritical]
//     reports an unaccepted CRITICAL finding.
//   - internal/cli (`outpost doctor`, `applyConfigChange`, `config edit`): runs
//     [CheckConfig] and optionally [CheckMCPJSON] (`--mcp-json`), printing
//     human-readable or JSON reports and failing on unaccepted
//     [SeverityCritical] (or [SeverityHigh] under `--strict`).
//
// # Checks, severity model & risk acceptance
//
// Findings use exported [Code*] constants across three severities —
// [SeverityCritical], [SeverityHigh], and [SeverityWarn] — with maps traversed
// in sorted key order for deterministic output:
//   - CRITICAL ([CodeInvalidUpstreamName], [CodePlaintextSecret],
//     [CodeReservedSecretRef], [CodeUnsandboxedStdio],
//     [CodeToxicExecNetworkCombo], [CodeBroadRWBind]): blocks startup when
//     `security.strict_audit_boot` is true and fails `outpost doctor`.
//   - HIGH ([CodeNonLoopbackIngress], [CodeDefaultAllowPolicy],
//     [CodeUnproxiedMCPStdio]): highlights risky network, policy, or
//     unproxied client configurations.
//   - WARN ([CodeUnsignedAuditLog]): flags disabled Ed25519 audit signing.
//   - Scoped risk waivers: exact `(code, target)` matches in
//     `security.accepted_risks` (with a non-empty `reason` and no wildcards)
//     mark waivable findings with `Accepted: true` so [HasCritical] ignores
//     them while keeping them visible for audits. [IsWaivable] blocks waiving
//     hard invariants ([CodeInvalidUpstreamName], [CodeReservedSecretRef],
//     [CodePlaintextSecret]).
//
// # Design notes & caveats
//
//   - Heuristic secret detection: inspects `Upstream.Env`, `Upstream.Headers`,
//     `Upstream.URL` (userinfo and query params), `Upstream.OAuth`, and
//     `mcp.json` entries. Value-based detectors (known prefixes `ghp_`,
//     `github_pat_`, `sk-`, `AKIA`, `xoxb-`, `xoxp-`, `AIza`, `Bearer `,
//     `op_live_`, entropy > 4.2 at len >= 20, or hex entropy >= 3.5 at
//     len >= 32) run before key-name checks. Benign booleans and config
//     metadata keys (`MAX_*`, `*_ENABLED`, `*_TTL`, `*_URL`, `*_PATH`, etc.)
//     do not trigger key-name false positives.
//   - Command & network checks: `isShellOrInterpreter` unwraps `env`
//     (including `-S`), `nice`, `timeout`, `stdbuf`, and `nohup`, matches known
//     shells/interpreters (and versioned binaries), and checks `--eval` on
//     wrapped commands without flagging generic `-c`/`-e` CLI flags.
//     `hasRestrictiveAllowedDomains` rejects blank or wildcard/all-address
//     entries (`*`, `*.*`, `**`, `0.0.0.0`, `0.0.0.0/0`, `::`, `::/0`).
//   - Scope limits of [CheckConfig]: does not audit `streamable_http` TLS or
//     `Sandbox.Seccomp`/`Landlock`; unparseable `Server.Listen` strings bypass
//     [CodeNonLoopbackIngress].
//   - Path matching limits: `isBroadOrSensitivePath` cleans `config.ExpandPath`
//     output lexically without symlink resolution. Protected files include
//     vault, master key, audit key (including `<dir(MasterKeyPath)>/audit.key`
//     fallback), TOFU store, and audit log paths.
package preflight
