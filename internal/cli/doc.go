// Package cli implements Outpost's Cobra command-line interface
// ([NewRootCmd]), global flags ([Options], [GlobalOpts]), and JSON output
// formatter ([PrintJSON]).
//
// # Architecture role
//
// `cmd/outpost` (`main` / `run`) constructs the root command via [NewRootCmd]
// with [version.Version], binds standard streams, invokes `Execute()`, and
// renders returned errors either to stdout as `{"error": "..."}` (when
// [GlobalOpts].JSON is true) or to stderr as `error: ...` before exiting `1`.
//
// Subcommands orchestrate Outpost's runtime and offline subsystems across
// downstream `internal/*` packages:
//   - `internal/daemon` ([daemon.New], [daemon.Daemon.Run]): launches the MCP
//     security proxy and control plane (`serve`).
//   - `internal/control` ([control.NewClient], [control.Client]): queries and
//     mutates the live daemon over the Unix control socket (`status`,
//     `upstream`, `reload`, `audit tail`, live-first `tofu`, `approvals`,
//     `approve`, `deny`, `session`).
//   - `internal/config` ([config.Load], [config.Save], [config.DefaultConfig],
//     [config.ExpandPath]): loads, validates, and updates `outpost.yaml`
//     (`init`, `doctor`, `audit-config`, `audit verify`, `client`, `secret`,
//     `totp init`, `policy check`, offline `tofu`, and `resolveSocketPath`).
//   - `internal/secrets` ([secrets.GenerateMasterKey], [secrets.OpenVault],
//     [secrets.Vault]): manages the `0600` master key and AES-256-GCM encrypted
//     vault (`init`, `doctor`, `secret`, `totp init`, offline `tofu`).
//   - `internal/audit` ([audit.LoadOrCreateSigner], [audit.LoadPublicKey],
//     [audit.VerifyChain], [audit.Event]): provisions Ed25519 audit signing
//     keys, formats streamed events, and verifies hash chains (`init`,
//     `audit tail`, `audit verify`).
//   - `internal/preflight` ([preflight.CheckConfig], [preflight.CheckMCPJSON],
//     [preflight.HasCritical]): runs static security checks (`audit-config`).
//   - `internal/tofu` ([tofu.OpenStore], [tofu.Store]): offline fallback access
//     to `tofu.json` (`tofu`) when the daemon control socket is unreachable.
//   - `internal/hitl` ([hitl.GenerateTOTPSecret], [hitl.FormatOTPAuthURI],
//     [hitl.VaultTOTPKey]): provisions RFC 6238 TOTP secrets (`totp init`).
//   - `internal/interceptor` ([interceptor.EvaluatePolicy]): offline policy
//     dry-run evaluation (`policy check`).
//   - `internal/detector` ([detector.ListModels], [detector.Resolve],
//     [detector.Pull]): checks and downloads pinned ONNX classifier models
//     (`models ls`, `models pull`, `doctor`).
//   - `internal/sandbox` ([sandbox.RunShim], [sandbox.LandlockABIVersion]):
//     executes inside Bubblewrap namespaces (`__sandbox-exec`) and reports
//     kernel Landlock support (`doctor`).
//   - `internal/version` ([version.Version], [version.Commit],
//     [version.String]): supplies build metadata for `--version` and `version`.
//
// # Command matrix
//
// Subcommands divide into three operational categories:
//   - Live control-socket commands (dial [control.Server] via [control.Client]):
//     `status`, `upstream ls|start|stop|restart`, `reload`,
//     `audit tail [-n] [-f]`, `approvals ls`, `approve <id> [--otp]`,
//     `deny <id> [--reason]`, `session ls|reset`, and
//     `tofu ls|trust|revoke|reset` (live-first, falling back to `tofu.json`
//     only when the daemon socket is unreachable).
//   - Local and offline commands (no running daemon required):
//     `init [--force]`, `doctor`, `audit-config [--strict] [--mcp-json]`,
//     `audit verify [--file] [--pub]`, `client add|ls|rm`,
//     `secret set|ls|rm`, `totp init [--force]`,
//     `policy check <client> <upstream> <tool>`, `models ls|pull`, `version`,
//     and `serve` (which starts the daemon itself).
//   - Internal sandbox shim (hidden): `__sandbox-exec` (`Hidden: true`,
//     `DisableFlagParsing: true`), mounted inside Bubblewrap as
//     `/.outpost-exec` to apply rlimits, Landlock rules, and the UDS egress
//     proxy bridge before `exec`.
//
// # Global flags and JSON output contract
//
// [NewRootCmd] registers persistent flags `--config`/`-c` (defaulting to
// `defaultConfigPath()`), `--socket`/`-s` (defaulting to `defaultSocketPath()`),
// and `--json` (`false`), plus Cobra's `--version` and `--help`.
//
// Every user subcommand checks [GlobalOpts].JSON. Human mode renders aligned
// tables and status lines to `cmd.OutOrStdout()`; JSON mode writes 2-space
// indented JSON with `SetEscapeHTML(false)` via `printJSONTo(cmd.OutOrStdout(),
// ...)` (or [PrintJSON] to `os.Stdout`) and propagates encoding/write errors.
// Empty list results normalize `nil` slices to `[]` rather than `null`.
//
// `SilenceUsage` and `SilenceErrors` are enabled on the root command so
// `cmd/outpost` formats errors cleanly once. Commands with special output
// behavior on `--json`:
//   - `audit tail --json` emits sequential pretty-printed [audit.Event] JSON
//     objects, one per event as records arrive.
//   - `doctor --json` writes its structured JSON report (`{"healthy": ...,
//     "checks": [...]}`) and returns a silent [ExitError] on failed checks so
//     only that single JSON object is emitted on `stdout`.
//   - `audit-config --strict --json` and `audit verify --json` write their
//     structured JSON report before returning an error on failed checks, so
//     `cmd/outpost` also emits a trailing `{"error": "..."}` object.
//
// # Socket and config resolution
//
// Configuration defaults to `os.UserConfigDir()/outpost/outpost.yaml` (falling
// back to `"outpost.yaml"` if the user config directory cannot be resolved) and
// may be overridden with `--config`/`-c`.
//
// Control-plane Unix socket resolution (`resolveSocketPath`) follows strict
// precedence:
//  1. Explicit `--socket`/`-s` (`cmd.Flags().Changed("socket")`) -> [GlobalOpts].SocketPath.
//  2. Configured `server.admin_socket` expanded via [config.ExpandPath] from a
//     best-effort [config.Load] of [GlobalOpts].ConfigPath (config load errors
//     fall through so control commands can still reach a default-socket daemon).
//  3. `defaultSocketPath()` (`$XDG_RUNTIME_DIR/outpost/admin.sock` if set,
//     otherwise `filepath.Join(os.TempDir(), fmt.Sprintf("outpost-%d.sock", os.Getuid()))`).
//
// `outpost serve` passes `""` to [daemon.New] unless `--socket` was explicitly
// changed so `internal/daemon` honors `cfg.Server.AdminSocket`; `outpost init`
// uses [GlobalOpts].SocketPath (explicit `--socket` or `defaultSocketPath()`)
// to populate `server.admin_socket` and `defaultDataDir()` (`$XDG_DATA_HOME/outpost`
// when `XDG_DATA_HOME` is absolute, otherwise `~/.local/share/outpost`) for
// data artifacts before writing `outpost.yaml` as the final step.
//
// # Security, concurrency, and contributor notes
//
//   - Key and vault files (`master.key`, `secrets.enc`, `audit.key`,
//     `outpost.yaml`) are created and verified with `0600` file and `0700`
//     parent directory permissions (`init`, `doctor`). `init` treats the
//     Ed25519 audit keypair as a unit (reconstructing a missing `audit.pub`
//     from an existing `audit.key`, or removing both under `--force`) and
//     surfaces `os.Stat` permission errors instead of treating them as missing.
//   - `outpost policy check` evaluates static config rules via
//     [interceptor.EvaluatePolicy] with an empty runtime blast-radius tier, so
//     it does not reflect runtime compiled `BlastRadius` (`max_tier`) limits
//     derived during live MCP tool discovery.
//   - [GlobalOpts] is package-level mutable state bound by [NewRootCmd] (which
//     resets `GlobalOpts = Options{}` on each call); automated tests in
//     `internal/cli` and `cmd/outpost` must run sequentially without
//     `t.Parallel()` and reset [GlobalOpts] during cleanup.
package cli
