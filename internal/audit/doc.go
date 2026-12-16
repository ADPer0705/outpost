// Package audit implements Outpost's runtime asynchronous, tamper-evident
// JSONL audit trail and live-tail fan-out broker for MCP traffic.
//
// Unlike internal/preflight (which performs static pre-boot security checks on
// `outpost.yaml` and `mcp.json`), audit records runtime request verdicts,
// HITL approval decisions, and sandbox egress proxy blocks as they occur.
//
// # Architecture role
//
// audit is a Layer-1 package whose only internal Outpost dependency is
// internal/core (`core.CanonicalizeJSON` for deterministic event hashing); all
// other imports are from the Go standard library. It is used across Outpost
// by:
//   - internal/daemon: loads or generates the Ed25519 signing keypair via
//     [LoadOrCreateSigner], constructs the process-wide [Logger] via
//     [NewSignedLogger] at startup, exposes `SubscribeAudit`, and drains it on
//     shutdown via [Logger.Close].
//   - internal/multiplexer, internal/hitl, and internal/sandbox
//     (`EgressProxy`): emit [Event] records through [Logger.Record].
//   - internal/control and internal/cli (`outpost audit`, `outpost audit
//     verify`, `outpost init`): stream live events via [Logger.Subscribe],
//     pre-generate signing keys during `init`, and validate log integrity
//     offline via [LoadPublicKey] and [VerifyChain].
//
// # Tamper-evident hash chain & signing
//
// When a non-nil [Signer] is attached to [Logger], each persisted [Event] is
// assigned a 1-based monotonic `Seq`, a `PrevHash` linking to the prior entry's
// `Hash` (starting from `genesisPrevHash`, 64 `'0'` hex characters), a SHA-256
// digest over `"<seq>:<prev_hash>:<RFC-8785-canonical-JSON>"` with `Timestamp`
// normalized to UTC and `Hash`/`Sig` cleared, and a hex-encoded Ed25519
// signature (`Sig`) over the hex `Hash` string.
//
// Across daemon restarts, [NewSignedLogger] scans the existing log file to
// preload the ring buffer and recover `(lastSeq, lastHash)` so the chain
// continues seamlessly from the previous head.
//
// # Concurrency, delivery & caveats
//
//   - Non-blocking best-effort delivery: [Logger.Record] never blocks callers
//     on disk I/O; events are dropped silently if the 256-entry queue is full
//     or after [Logger.Close]. [Logger.Subscribe] drops live frames for any
//     subscriber whose 64-event channel fills.
//   - Single-writer ownership: [Logger] serializes signing, file writes, ring
//     updates (last 100 events), and subscriber fan-out inside a single
//     background goroutine. Only one [Logger] may write to a given
//     `audit.jsonl` at a time; concurrent writers will corrupt `Seq`/`PrevHash`
//     chaining.
//   - Write durability & chain safety: events are appended via `os.File.Write`
//     without `fsync`. Inside the background loop, a signing or write failure
//     skips persisting the entry so an unsigned or partial record cannot
//     corrupt the chain, and `lastSeq`/`lastHash` advance only after a clean
//     write. On startup, `preloadRing` returns read/scanner errors (such as
//     lines exceeding 4 MiB) and, when signing is enabled, strictly verifies
//     every existing entry's JSON, sequence, hash, and Ed25519 signature
//     instead of silently resetting the chain head.
//   - Log & key rotation: [VerifyChain] expects a contiguous `seq = 1..N`
//     chain from `genesisPrevHash` verifiable under a single Ed25519 public key
//     (with lines up to 4 MiB). Mixing unsigned and signed entries, or rotating
//     `audit.key`/`audit.pub` without rotating `audit.jsonl`, breaks offline
//     verification.
//   - Shutdown & reload: [Logger.Close] drains already-queued channel events
//     and closes subscribers and the log file. `internal/daemon` builds
//     [Signer] and [Logger] once at boot; configuration hot-reload does not
//     swap them.
package audit
