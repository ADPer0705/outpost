// Package preflight implements Outpost's pre-boot static security analyzer
// for `outpost.yaml` ([CheckConfig]) and external `mcp.json` client configs
// ([CheckMCPJSON]).
//
// Unlike internal/audit (which records runtime tamper-evident JSONL audit logs
// and OTLP spans), preflight performs pure static configuration checks before
// spawning any upstream MCP servers.
//
// # Architecture role
//
// preflight is a Layer-1 package whose only internal Outpost dependencies are
// internal/config (`Config`, `BoolVal`, `ExpandPath`) and internal/secrets
// (`SecretPrefix`, `ValidateName`, `IsReservedName`); all other imports are
// from the Go standard library. It is used across Outpost by:
//   - internal/daemon (`New`): invokes [CheckConfig] at startup when
//     `security.strict_audit_boot` is enabled and aborts boot if [HasCritical]
//     reports true.
//   - internal/cli (`outpost preflight`): runs [CheckConfig] and optionally
//     [CheckMCPJSON] (`--mcp-json`), printing human-readable or JSON findings
//     and exiting non-zero under `--strict` when [HasCritical] is true.
//
// # Checks & severity model
//
// Findings are classified into three severities — [SeverityCritical],
// [SeverityHigh], and [SeverityWarn] — and maps are traversed in sorted key
// order for deterministic output:
//   - CRITICAL (`INVALID_UPSTREAM_NAME`, `PLAINTEXT_SECRET`,
//     `RESERVED_SECRET_REF`, `UNSANDBOXED_STDIO`, `TOXIC_EXEC_NETWORK_COMBO`,
//     `BROAD_RW_BIND`): blocks daemon boot when `security.strict_audit_boot` is
//     true and fails `outpost preflight --strict`.
//   - HIGH (`NON_LOOPBACK_INGRESS`, `DEFAULT_ALLOW_POLICY`,
//     `UNPROXIED_MCP_STDIO`): highlights risky network, policy, or unproxied
//     client configurations.
//   - WARN (`UNSIGNED_AUDIT_LOG`): flags disabled Ed25519 audit log signing.
//
// # Design notes & caveats
//
//   - Heuristic secret detection: `checkMapSecrets` flags reserved internal
//     `secret://` references (`secrets.IsReservedName`) as
//     `RESERVED_SECRET_REF` and strips valid `secrets.SecretPrefix` references
//     (`secret://<name>` matching `[A-Za-z0-9_.-]+`, so bare `"secret://"`
//     still triggers `PLAINTEXT_SECRET`) to inspect any non-auth-scheme
//     (`Bearer`/`Basic`/`Token`) remainder for plaintext secrets. It checks
//     unambiguous key substrings (`TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`,
//     `CREDENTIAL`, `AUTHORIZATION`), exact non-alphanumeric-delimited key
//     tokens (`PAT`, `KEY`, `AUTH`, `APIKEY`, `ACCESSKEY`, `PRIVATEKEY`,
//     `CLIENTSECRET`, `BEARER`) so `PATH`/`GOPATH`/`KEYBOARD_LAYOUT`/`AUTHOR`
//     do not false-positive, well-known token prefixes (`ghp_`, `github_pat_`,
//     `sk-`, `AKIA`, `xoxb-`, `xoxp-`, `AIza`, `op_live_`, `Bearer `), values
//     of length >= 20 with byte-level Shannon entropy > 4.2 bits/byte, or
//     hex-only values of length >= 32 with entropy >= 3.5 bits/byte. Dedicated
//     OAuth secret fields (`OAuth.ClientSecret`, `OAuth.SubjectToken`) emit
//     `RESERVED_SECRET_REF` for reserved names or `PLAINTEXT_SECRET` whenever
//     non-empty without a valid `secret://<name>` reference.
//   - Scope limits of [CheckConfig]: checks `Upstream.Env`, `Upstream.Headers`,
//     and `Upstream.OAuth` secrets, flags `NON_LOOPBACK_INGRESS` when
//     `Server.Listen` parses via `net.SplitHostPort` to anything other than
//     `"localhost"` or a `net.IP.IsLoopback()` address without `AllowedHosts`,
//     and evaluates sandbox/exec/bind checks only for `stdio` upstreams (it
//     does not audit `streamable_http` TLS/`AllowLoopback` or
//     `Sandbox.Seccomp`/`Sandbox.Landlock`). Unparseable `Server.Listen`
//     strings bypass `NON_LOOPBACK_INGRESS`.
//   - Path matching limits: `isBroadOrSensitivePath` cleans `config.ExpandPath`
//     output lexically without resolving filesystem symlinks. `/`, `/home`, and
//     `$HOME` use exact equality, whereas `/etc`, `/usr`, `/var`, `/bin`,
//     `/lib`, `/lib64`, `/sbin`, `/root`, `/proc`, `/sys`, `/dev`,
//     `$HOME/{.ssh,.gnupg,.aws,.kube,.config,.local}`, and configured Outpost
//     protected files (`MasterKeyPath`, `VaultPath`, `AuditSign.PrivateKeyPath`,
//     `TOFU.StorePath`, `AuditLog`) match both the path and any nested subpath.
//   - Scope of [CheckMCPJSON]: decodes `command`, `url`, `env`, and `headers`,
//     scanning `env`/`headers`, embedded `url` userinfo (`u.User != nil`), and
//     `url` query parameters for plaintext/reserved secrets, and flagging any
//     server with a non-empty `command` as `UNPROXIED_MCP_STDIO`.
package preflight
