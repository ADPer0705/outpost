// Package tofu provides atomic, HKDF/HMAC-SHA256 authenticated Trust On First
// Use (TOFU) tool definition pinning and automatic rug-pull quarantine for
// discovered MCP tools.
//
// # Architecture role
//
// [Store] anchors tool integrity across the control plane and discovery path:
//   - `internal/daemon` derives a 32-byte HKDF-SHA256 subkey
//     (`"outpost-tofu-hmac-v2"`) from `internal/secrets.Vault`, opens [Store]
//     (defaulting to `<dir(Observability.AuditLog)>/tofu.json` when
//     `TOFUConfig.StorePath` is empty), and wires it into `internal/discovery`
//     and `internal/control` (`/v1/tofu` list/approve/revoke/reset endpoints).
//   - `internal/discovery` (`Guard.InspectDiscoveredTools` and
//     `Guard.LookupTool`) calls [Store.VerifyOrPin] on `tools/list` syncs
//     (passing pre-sanitized, compiled metadata) and [Store.Get] on
//     `tools/call` lookups; quarantined tools are blocked by
//     `internal/multiplexer`.
//   - `internal/cli` (`outpost tofu ls/trust/revoke/reset`) queries the live
//     daemon over the control socket when running and falls back to
//     [OpenStore] offline.
//
// # Pinning, canonicalization, and tamper detection
//
// [Store.VerifyOrPin] canonicalizes `InputSchema`, `Annotations`, and the
// `{annotations, description, inputSchema, name, upstream}` envelope using
// [core.CanonicalizeJSON] (RFC 8785 JCS) so benign JSON key reordering or
// formatting changes do not cause false rug-pull alarms. It then computes a
// SHA-256 `CanonicalHash` and an HMAC-SHA256 `HMAC` using `hmacKey`.
//
// On disk, [Store] validates schema version `1` and signs all records with a
// whole-store `StoreHMAC` covering key, `Upstream`, `Tool`, `HMAC`,
// `CanonicalHash`, `Status`, `PendingHMAC`, `PendingHash`, `QuarantineReason`,
// `Tier`, `ExfilSink`, and `LyingHint` (sorted by key, NUL-delimited). On
// [OpenStore], if `StoreHMAC` fails constant-time verification, [Store] marks
// itself tampered ([Store.IsTampered]) and quarantines every loaded record in
// memory without overwriting the disk file, preserving forensic evidence.
//
// # Lifecycle and quarantine workflow
//
//   - First sight: Pins as [StatusTrusted], or as [StatusQuarantined] when
//     `pinNewAsQuarantined` is true (returning [ErrQuarantined]). Any existing
//     pin whose status is not [StatusTrusted] fails closed as quarantined.
//   - Rug-pull detection: Any mutation to a trusted tool's canonical envelope
//     transitions the pin to [StatusQuarantined], records `PendingHMAC` /
//     `PendingHash`, and returns [ErrRugPull].
//   - Operator resolution: [Store.Approve] promotes any pending mutated
//     definition and restores [StatusTrusted]; [Store.Revoke] manually
//     quarantines a pin; [Store.Reset] deletes pins for one upstream or clears
//     all pins and any tampered state when `upstream` is empty.
//
// # Concurrency and contributor notes
//
// [Store] protects `records` with a `sync.RWMutex`, serializes disk access
// with `flock`, and persists updates atomically via `os.CreateTemp` (`0o600`),
// file `fsync`, `os.Rename`, and parent-directory `fsync`. Passing an empty or
// whitespace-only `path` runs [Store] in memory-only mode (useful for tests and
// benchmarks).
//
// All exported methods are nil-receiver safe. Persistence failures roll back
// in-memory mutations for new pins, metadata updates, [Store.Approve],
// [Store.Revoke], and [Store.Reset], while keeping rug-pull quarantines fail-
// closed in memory.
package tofu
