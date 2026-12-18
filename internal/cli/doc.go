// Package cli implements Outpost's Cobra command-line interface
// ([NewRootCmd]), global flags ([Options], [GlobalOpts]), config-change
// orchestrator (applyConfigChange), and JSON output formatter (printJSONTo).
//
// # Architecture role
//
// cmd/outpost (main / run) constructs the root command via [NewRootCmd] with
// [version.Version], binds standard streams, invokes Execute(), and renders
// returned errors either to stdout as {"error": "..."} (when [GlobalOpts].JSON
// is true) or to stderr as error: ... before exiting 1 (or ExitError.Code
// without extra formatting when a command returns an [ExitError]).
//
// Subcommands orchestrate Outpost's runtime and offline subsystems across
// downstream internal/* packages:
//
//   - internal/daemon ([daemon.New], [daemon.Daemon.Run]): launches the MCP
//     security proxy and control plane (serve).
//   - internal/control ([control.NewClient], [control.Client]): queries and
//     mutates the live daemon over the Unix control socket (status, reload,
//     audit tail, live upstream actions/status, live-first tofu, approval,
//     session, and auto-reload inside applyConfigChange).
//   - internal/config ([config.Load], [config.Save], [config.WithLock],
//     [config.DefaultConfig], [config.DefaultSandboxROBinds],
//     [config.ExpandPath]): loads, validates, and atomically updates
//     outpost.yaml (init, doctor, audit verify, upstream, client, policy,
//     secret, config, approval totp init, offline tofu, and
//     resolveSocketPath).
//   - internal/secrets ([secrets.GenerateMasterKey], [secrets.OpenVault],
//     [secrets.Vault]): manages the 0600 master key and AES-256-GCM encrypted
//     vault (init, doctor, secret, approval totp init, offline tofu).
//   - internal/audit ([audit.LoadOrCreateSigner], [audit.LoadPublicKey],
//     [audit.VerifyChain], [audit.Event]): provisions Ed25519 audit signing
//     keys, formats streamed events, and verifies hash chains (init,
//     audit tail, audit verify).
//   - internal/preflight ([preflight.CheckConfig], [preflight.CheckMCPJSON]):
//     runs static security audits in doctor (and enforces strict_audit_boot
//     gates in applyConfigChange and config edit).
//   - internal/tofu ([tofu.OpenStore], [tofu.Store]): offline fallback access
//     to tofu.json (tofu) when the daemon control socket is unreachable.
//   - internal/hitl ([hitl.GenerateTOTPSecret], [hitl.FormatOTPAuthURI],
//     [hitl.VaultTOTPKey]): provisions RFC 6238 TOTP secrets (approval totp
//     init).
//   - internal/interceptor ([interceptor.EvaluatePolicy]): offline policy
//     dry-run evaluation (policy check).
//   - internal/detector ([detector.PinnedModel], [detector.Resolve],
//     [detector.Pull]): checks and downloads pinned Model2Vec detector weights
//     (model ls, model pull, doctor).
//   - internal/sandbox ([sandbox.RunShim], [sandbox.LandlockABIVersion]):
//     executes inside Bubblewrap namespaces (__sandbox-exec) and reports
//     kernel Landlock support (doctor).
//   - internal/version ([version.Version], [version.Commit],
//     [version.String]): supplies build metadata for --version and version.
//
// # Command tree & Cobra groups
//
// Visible top-level commands are organized into five Cobra workflow groups:
//
//   - Getting Started: init [--force], doctor [--strict] [--mcp-json PATH]
//     [--only host,config,detector,security]
//   - Daemon: serve, status, reload
//   - Upstreams & Access: upstream (ls, show, add, set, rm, start, stop,
//     restart), client (ls, add, rm, rotate, set), policy (ls, show, add, set,
//     rm, rule add|rm, check), secret (set, ls, rm)
//   - Runtime Security: approval (ls, allow, deny, totp init), session (ls,
//     reset), tofu (ls, trust, quarantine, reset), audit (tail, verify)
//   - Configuration & Models: config (path, show, edit), model (ls, pull)
//   - Additional Commands: version, completion, help (and hidden internal
//     __sandbox-exec)
//
// # Global flags and JSON output contract
//
// [NewRootCmd] registers persistent flags --config/-c (defaulting to
// [config.DefaultConfigPath]), --socket/-s (defaulting to
// [config.DefaultSocketPath]), and --json (false), plus Cobra's --version,
// --help, and completion subcommand.
//
// Every user subcommand checks [GlobalOpts].JSON. Human mode renders aligned
// tables and status lines to cmd.OutOrStdout(); JSON mode writes 2-space
// indented JSON with SetEscapeHTML(false) via printJSONTo(cmd.OutOrStdout(),
// ...) and propagates encoding/write errors. Empty list results normalize nil
// slices to [] rather than null.
//
// Config-mutating commands (upstream add|set|rm, client add|rm|rotate|set,
// policy add|set|rm|rule add|rm, config edit) share applyConfigChange (and
// strict-boot gating in config edit): mutations run under [config.WithLock],
// refuse new CRITICAL preflight findings when StrictAuditBoot is enabled, save
// atomically, and live-reload a reachable daemon unless --no-reload is passed
// (returning "reloaded": true|false in JSON output).
//
// SilenceUsage and SilenceErrors are enabled on the root command so
// cmd/outpost formats errors cleanly once. Commands that emit a structured JSON
// report before failing (doctor --json, audit verify --json) return an
// [ExitError] so only that single JSON object is emitted on stdout.
//
// # Socket and config resolution
//
// Configuration defaults to os.UserConfigDir()/outpost/outpost.yaml (falling
// back to "outpost.yaml" if the user config directory cannot be resolved) and
// may be overridden with --config/-c.
//
// Control-plane Unix socket resolution (resolveSocketPath) follows strict
// precedence:
//
//  1. Explicit --socket/-s (cmd.Flags().Changed("socket")) -> expanded
//     [GlobalOpts].SocketPath.
//  2. Configured server.admin_socket expanded via [config.ExpandPath] from
//     [config.Load] of [GlobalOpts].ConfigPath (missing default config falls
//     through cleanly, while invalid YAML or explicit --config errors fail).
//  3. Expanded [GlobalOpts].SocketPath when non-empty.
//  4. [config.DefaultSocketPath] ($XDG_RUNTIME_DIR/outpost/admin.sock when
//     XDG_RUNTIME_DIR is an absolute path, otherwise
//     os.TempDir()/outpost-<uid>/admin.sock).
//
// # Security, concurrency, and contributor notes
//
//   - Key and vault files (master.key, secrets.enc, audit.key, outpost.yaml)
//     are created and verified with 0600 file and 0700 parent directory
//     permissions (init, doctor).
//   - outpost policy check evaluates static config rules via
//     [interceptor.EvaluatePolicy] with an empty runtime blast-radius tier, so
//     it does not reflect runtime compiled BlastRadius (max_tier) limits
//     derived during live MCP tool discovery.
//   - [GlobalOpts] is package-level mutable state bound by [NewRootCmd] (which
//     resets GlobalOpts = Options{} on each call); automated tests in
//     internal/cli and cmd/outpost must run sequentially without t.Parallel()
//     and reset [GlobalOpts] during cleanup.
package cli
