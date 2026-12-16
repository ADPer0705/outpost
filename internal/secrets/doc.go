// Package secrets implements an AES-256-GCM encrypted vault for upstream
// credentials and derived domain subkeys.
//
// # Architecture role
//
// secrets is a zero-internal-dependency leaf package (stdlib only). It is used
// across Outpost by:
//   - internal/cli (`init`, `secret`, `approval`, `doctor`, `tofu`) for setup
//     and CRUD
//   - internal/daemon & internal/supervisor for loading the vault and resolving
//     `secret://` references in upstream Env/Headers
//   - internal/broker for resolving OAuth credentials
//   - internal/dlp for snapshotting secret values to redact from responses
//   - internal/hitl & internal/preflight for domain-separated subkey
//     derivation and secret-reference auditing
//
// # Storage & security model
//
// Secrets are stored on disk as an [encryptedEnvelope] JSON file encrypted with
// AES-256-GCM using a 32-byte hex-encoded master key (0600 file permissions,
// 0700 parent directory). Writes are atomic via `os.CreateTemp`
// (`.secrets.enc-*.tmp`), `fsync`, and `os.Rename`.
// Domain-specific subkeys are derived via HKDF-SHA256 ([Vault.DeriveSubkey]).
// Upstream `secret://` resolution ([Vault.ResolveMap], [Vault.ResolveValue])
// refuses keys starting with [ReservedPrefix] (`__outpost_`) so internal secrets
// such as the HITL TOTP seed cannot be exfiltrated into upstream environments.
//
// # Disk-backed design & concurrency
//
// [Vault] intentionally does not maintain an in-memory plaintext cache of the
// secrets map:
//   - Hot-path isolation: normal MCP request/response traffic does not touch
//     [Vault]. `internal/dlp` compiles an in-memory Aho-Corasick matcher from
//     [Vault.Snapshot] on startup/reload, `internal/supervisor` resolves
//     upstream Env/Headers at process launch, and `internal/broker` caches
//     minted OAuth access tokens.
//   - Multi-process freshness without IPC: CLI commands (`outpost secret
//     set/rm`, `outpost approval totp init`) mutate `secrets.enc` in separate
//     processes; reading from disk makes updates immediately visible to HITL
//     approvals, upstream launches, and OAuth token refreshes (DLP still
//     requires reload).
//   - Minimal plaintext residency: decrypted secret maps exist only as
//     short-lived locals per operation rather than staying pinned on the heap.
//
// Mutations ([Vault.InitEmpty], [Vault.Set], [Vault.Delete]) serialize across
// both goroutines (in-process mutex) and Unix OS processes (`flock(LOCK_EX)` on
// a sidecar `<vaultPath>.lock` file) around the full read-modify-write cycle.
// Locking the sidecar instead of `secrets.enc` avoids inode-replacement races
// during `os.Rename`. Readers ([Vault.Get], [Vault.List], [Vault.Snapshot],
// [Vault.ResolveMap], [Vault.ResolveValue]) are lock-free and observe an
// atomic pre- or post-rename file snapshot.
package secrets
