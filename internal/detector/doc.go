// Package detector provides Outpost's prompt-injection classification,
// semantic clause embedding, ONNX sidecar lifecycle supervision, and pinned
// HuggingFace model management (`outpost-detector`).
//
// # Architecture role
//
// detector is a Layer-1 package whose only internal Outpost dependency is
// internal/config (`DetectorConfig`, `ExpandPath`); all other imports are from
// the Go standard library. It integrates across startup, runtime interception,
// and CLI model tooling:
//   - internal/daemon (`daemon.New` & `Daemon.Close`): constructs a shared
//     [*Service] via [NewService] from `cfg.Security.Detector`, injects it into
//     `internal/session` (as `session.InjectionClassifier`) and `internal/taint`
//     (as `taint.SemanticEmbedder`), and terminates the sidecar via
//     [Service.Close] on shutdown.
//   - internal/session (`Manager.OnResponse`): calls [Service.ClassifyInjection]
//     on tool response payloads and sliding recent untrusted/semi-trusted chunk
//     windows to drive `untrustedInputIngested` and monotonic `riskScore`
//     accumulation (`internal/detector` itself is stateless per call).
//   - internal/taint (`Store.OnResponse` & `Store.OnRequest` ->
//     `evaluateSemanticMaxSim`): checks [Service.Healthy] and calls
//     [Service.EmbedClauses] when `embed_model_dir` is configured to embed
//     confidential response clauses and detect paraphrased exfiltration on
//     `ExfilSink` requests.
//   - internal/cli (`outpost models ls` / `outpost models pull`): uses
//     [ListModels], [Resolve], [Pull], [DefaultModel], and [DefaultVariant] to
//     inspect and download SHA-256 verified ONNX classifier weights.
//
// # Design choices, protocol & caveats
//
//   - Hybrid scoring & FailMode: [HeuristicScore] always runs locally in
//     < 0.1 ms with whitespace normalization and order-independent scoring
//     (capped at `0.96`). When `DetectorConfig.Enabled` is true and a
//     classifier model is loaded, [Service.ClassifyInjection] runs the ONNX
//     worker and keeps `max(heuristic, workerScore)`. If the worker is
//     unavailable (`!ready`) or fails/times out mid-call while `Enabled` is
//     true, `FailMode` `"closed"` or `"escalate"` raises scores to at least
//     `0.40` (pushing `internal/session` into `ELEVATED` risk); `"open"` leaves
//     heuristic scores unchanged.
//   - Deadlock-free stdio JSONL IPC: `roundTrip` serializes wire frames under
//     `ioMu` separately from worker state under `mu`, validates matching
//     response IDs, spawns a goroutine for stdin write + stdout scan bounded by
//     `workerCallTimeout` (`150ms`, vs. `5s` for startup `probe`), and kills
//     the child process group (`Setpgid: true`, `SIGKILL`) on timeout, I/O
//     failure, or protocol desync. There is no automatic respawn after a crash
//     or timeout kill.
//   - Pinned models vs. embedder dir: `manifest` pins HuggingFace repo,
//     commit `Revision`, byte sizes, and SHA-256 digests (`Pull` bounds reads
//     to `Size+1`, verifies streams into `<dst>.tmp`, checks `Close`, and
//     promotes via atomic `os.Rename`; `Resolve` checks file existence via
//     `os.Stat` for fast startup). `EmbedModelDir` is not in `manifest`;
//     `startWorker` reads `model.onnx` and `tokenizer.json` directly from that
//     directory, and returns an error if an explicitly configured classifier
//     `Model`/`ModelDir` fails to resolve.
package detector
