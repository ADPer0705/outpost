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
//   - internal/daemon (`daemon.New` & `Daemon.Run`): constructs a shared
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
//     true, `FailMode` `"escalate"` (also the default when `FailMode` is empty
//     `""` or unrecognized) or `"closed"` raises scores to at least `0.50`
//     (pushing `internal/session` into `ELEVATED` risk, with `"closed"` also
//     returning an error); `"open"` leaves heuristic scores unchanged. On
//     startup failure, only `"closed"` aborts [NewService], whereas
//     `"escalate"`/`""`/`"open"` allow degraded fallback.
//   - Deadlock-free stdio JSONL IPC, stderr capture & graceful shutdown:
//     `roundTrip` checks caller `ctx.Err()` before and after acquiring `ioMu`
//     without killing a healthy worker on per-request cancellation, serializes
//     wire frames under `ioMu` separately from worker state under `mu`,
//     validates matching response IDs, and spawns a goroutine for stdin write +
//     stdout scan bounded by `lifeCtx` and `workerCallTimeout` (`5s`, matching
//     `workerProbeTimeout` for startup `probe`). `startWorker` holds `ioMu`,
//     attaches a bounded `8 KiB` `tailBuffer` to `cmd.Stderr` so startup/runtime
//     diagnostics are preserved on failure (`(stderr: ...)`), and keeps
//     `ready == false` until `"probe"` succeeds. [Service.Close] cancels
//     background respawn, sends a `"shutdown"` RPC (`200ms` timeout), waits
//     briefly for clean exit, falls back to process-group `SIGKILL`
//     (`Setpgid: true`) if the worker hangs, and synchronizes concurrent
//     callers so none return before teardown completes.
//   - Bounded background respawn: once a worker has started cleanly at least
//     once (`everReady`), unexpected runtime crashes, I/O/desync errors, or
//     timeout kills trigger bounded background respawn with exponential backoff
//     (`1s` base up to `30s` max), a `5`-consecutive-failure cap (resetting only
//     after `>= 30s` of continuous healthy uptime), and a `5`-per-`60s` sliding
//     rate limit. Initial startup failures (`everReady == false`) do not spawn
//     background retries.
//   - Pinned models, variant fallback & embedder dir: `manifest` pins
//     HuggingFace repo, commit `Revision`, byte sizes, and SHA-256 digests
//     (`Pull` bounds reads to `Size+1`, streams into a unique `.<LocalName>.*.tmp`
//     file with `0o644` permissions, calls `Sync` and `Close`, and promotes via
//     atomic `os.Rename`; `Resolve` checks
//     regular-file existence via `os.Stat` and rejects directories; [ListModels]
//     returns a defensive deep copy). [Resolve] strictly checks the requested
//     variant when `variantName` is non-empty, and when `variantName` is empty
//     tries [DefaultVariant] (`"fp32"`) before falling back to other cataloged
//     variants (`"int8"`) in either custom `modelDir` or the local cache (and
//     across cataloged models when `modelID`, `variantName`, and `modelDir` are
//     all empty). `EmbedModelDir` is not in `manifest`; `startWorker` reads
//     `model.onnx` and `tokenizer.json` directly from that directory, and
//     returns an error if an explicitly configured `Model`, `Variant`, or
//     `ModelDir` fails to resolve.
package detector
