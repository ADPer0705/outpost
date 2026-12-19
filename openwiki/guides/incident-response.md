---
type: how-to
title: Incident response
description: Runbooks for rug-pull quarantine, session quarantine, token compromise, HITL floods, and suspected audit tampering.
tags: [guide, incident-response, runbook, security]
verified:
  - by: openwiki/0.10.0
    at: 2026-12-19T09:21:32.749Z
sources:
  - id: openwiki-source-1bafc7f6eefa556149fdde20
    resource: repo://internal/audit/doc.go
  - id: openwiki-source-d5ab79206fb63871fee698fe
    resource: repo://internal/hitl/doc.go
  - id: openwiki-source-217ae936288f790bdcd15d17
    resource: repo://internal/preflight/doc.go
  - id: openwiki-source-2a54776da7eed685839482f1
    resource: repo://internal/session/doc.go
  - id: openwiki-source-764db7664d73ea94cd28da90
    resource: repo://internal/tofu/doc.go
generated: { by: "opencode", at: "2026-12-19T09:21:32.749Z" }
---

# Incident response

Outpost fails closed, so most incidents surface as denials. These runbooks assume a running daemon and operator shell access; every action below is also available in the [Web UI](web-ui.md).

## 1. Tool quarantined after a definition change (possible rug-pull)

Tools that change definition are pinned as quarantined (`-32010`) while the pending definition is stored for review.

```bash
outpost tofu ls                 # quarantined tools show tier/exfil/lying-hint flags
outpost tofu trust <upstream__tool>      # promote the PENDING definition if you verified the change
outpost tofu quarantine <upstream__tool> # keep it blocked deliberately
outpost tofu reset <upstream>   # clear pins for one upstream (next sighting re-pins fresh)
```

> [!CAUTION]
> If the whole TOFU store reports tampered (`IsTampered` after a failed store HMAC), every pin is quarantined in memory and the on-disk file is preserved for forensics. Restoring from backup is preferable to mass-trusting.

Decision rule: trust only when you can explain the diff (diff the pending schema/description in the UI or control API). A mutation that widens arguments, adds network-shaped parameters, or changes a read tool into a write/exec tool is a rug-pull until proven otherwise — remember the compiled tier is recomputed from the new definition.

## 2. Session stuck in QUARANTINE

A session at risk ≥ 70 denies `ExfilSink`/`TIER_1_WRITE`+ calls (`-32001`). Risk never decays with time; it clears on operator reset or 30-minute idle eviction.

```bash
outpost session ls              # find the (client, session) and its score/flags
outpost session reset <id>      # clears risk AND taint buffers atomically
```

Reset only after checking recent audit events for that session (injection payloads, `lying_hint` bumps, denied exfil attempts). Resetting a session that is still ingesting malicious tool output just restarts the climb.

## 3. Suspected token or secret compromise

```bash
outpost client rotate <id>      # old bearer token dies immediately (live reload)
outpost client rm <id>          # or remove the client entirely
outpost secret set <name> …     # replace vault values; then reload + restart affected upstreams
```

Client rotation is a config change: it reloads live. Vault secret changes are picked up by on-demand resolutions immediately (the vault is disk-backed), but DLP redaction snapshots and upstream process environments need a reload/upstream restart respectively. Treat any secret that appeared in audit reasons as compromised — reasons are scrubbed, so appearance implies a scrubber miss worth investigating.

## 4. HITL approval flood

Approvals are capped (256 pending; the gate fails closed beyond that) and time out at 120 s by default (`-32013`). A flood usually means a policy `ask` rule is too broad, a session went `ELEVATED`, or an upstream is emitting injection-like output.

```bash
outpost approval ls             # what is pending and why
outpost approval deny <id>      # deny never requires TOTP — use it freely under pressure
outpost session ls              # check for an elevated/quarantined session driving asks
```

Denying is always safe and never needs a TOTP code; approving `TIER_3_DESTRUCTIVE` work does. If asks are legitimate but constant, fix the policy (narrow the `ask` rule, add `max_tier`) rather than training operators to rubber-stamp.

## 5. Suspected audit tampering

```bash
outpost audit verify            # offline Ed25519 + hash-chain verification
outpost audit tail --lines 50   # what the daemon recorded recently
```

Verification expects one contiguous `seq = 1..N` chain under a single public key. A break means truncation, edited lines, or mixed keys (e.g. a rotated `audit.key` without rotating `audit.jsonl` — rotation breaks verification by design). Preserve the file as evidence before any repair; note the writer is single-owner (two daemons on one log corrupt the chain), and writes are not fsynced, so a crash can lose the tail without creating a forgery gap detectable beyond the last record.

## 6. Strict-boot refusal after a config change

`doctor`/reload/boot refuse unaccepted CRITICAL findings under `security.strict_audit_boot`. Fix the finding, or record a scoped waiver:

```yaml
security:
  accepted_risks:
    - code: "TOXIC_EXEC_NETWORK_COMBO"   # exact code from doctor output
      target: "my-upstream"              # exact (code, target) pair — no wildcards
      reason: "ticket / justification"
```

Waivers never apply to hard invariants (invalid upstream names, reserved secret references, plaintext secrets). See [Human oversight, audit, and preflight](../security/human-oversight-audit-and-preflight.md).
