# Security

Deep dives into Outpost's layered security mechanisms, invariants, and intentional caveats. Start with the [Security model](../concepts/security-model.md) for the high-level threat model before diving into individual layers.

## Defense layers

1. **[Identity and access (IAM)](identity-and-access.md)** — Bearer clients, policy profiles with blast-radius caps, control-socket `SO_PEERCRED` boundary, UI session auth, and outbound identity.
2. **[Tool trust and input inspection](tool-trust-and-input-inspection.md)** — Discovery sanitization, adversarial blast-radius compilation, TOFU rug-pull pinning, and recursive argument unwrapping/inspection.
3. **[DLP, taint, and session risk](dlp-taint-and-session-risk.md)** — Outbound DLP redaction, cross-turn taint tracking (entities, Salami buffers, Winnowing shingles, semantic MaxSim), the session risk FSM, and the in-process detector.
4. **[Sandbox, network, and runtime limits](sandbox-network-and-runtime-limits.md)** — Bubblewrap, seccomp-BPF, Landlock VFS, SSRF-pinned egress proxies, supervisor lifecycle, and rate/loop/idempotency limits.
5. **[Secrets and credential brokering](secrets-and-credential-brokering.md)** — AES-256-GCM vault design, `secret://` resolution hygiene, HKDF subkeys, and per-upstream OAuth 2.1 brokering with mTLS.
6. **[Human oversight, audit, and preflight](human-oversight-audit-and-preflight.md)** — HITL yield-and-resume approvals with replay-protected TOTP, the Ed25519 hash-chained audit trail, and `doctor`/preflight static auditing with `strict_audit_boot`.

Related: [Incident response](../guides/incident-response.md) · [Errors and limits](../reference/errors-and-limits.md) · [Wiki home](../index.md)
