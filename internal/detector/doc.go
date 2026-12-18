// Package detector provides Outpost's pure-Go prompt-injection scoring,
// semantic clause embeddings, and pinned Model2Vec model management.
//
// # Architecture role
//
// detector is a Layer-1 package whose only internal Outpost dependency is
// internal/config (`DetectorConfig`, `ExpandPath`); all other imports are from
// the Go standard library (zero CGO, zero external sidecar binaries). It
// integrates across startup, runtime interception, and CLI model tooling:
//   - internal/daemon (`daemon.New` & `Daemon.Run`): constructs a shared
//     [*Service] via [NewService] from `cfg.Security.Detector`, injects it
//     into `internal/session` (`InjectionClassifier`) and `internal/taint`
//     (`SemanticEmbedder`), and closes it on shutdown.
//   - internal/session (`Manager.OnResponse`): invokes
//     [Service.ClassifyInjection] on tool response payloads and sliding recent
//     windows to drive `untrustedInputIngested` and monotonic `riskScore`
//     accumulation (`internal/detector` itself is stateless per call).
//   - internal/taint (`Store.OnResponse` & `Store.OnRequest` ->
//     `evaluateSemanticMaxSim`): checks [Service.Healthy] and calls
//     [Service.EmbedClauses] when enabled to embed confidential response
//     clauses and detect paraphrased exfiltration on `ExfilSink` requests.
//   - internal/cli (`outpost model ls`, `outpost model pull`,
//     `outpost doctor`): uses [PinnedModel], [Resolve], and [Pull] to inspect
//     and download SHA-256 verified weights.
//
// # Hybrid detection & FailMode
//
//   - Layer 1 ([HeuristicScore]): always runs locally in < 0.1 ms, normalizing
//     fullwidth/zero-width/spaced-letter obfuscation, inspecting hidden
//     surfaces (HTML comments, link titles, inline Base64), checking delimiter
//     breakouts and markdown image exfil beacons, and matching attack phrases.
//   - Layer 2 (in-process Model2Vec `potion-base-8M`): when
//     `DetectorConfig.Enabled` is true and weights are loaded, embeds
//     overlapping 4..28-word clauses into 256-dim L2-normalized vectors in pure
//     Go and scores them contrastively against curated attack vs. benign
//     developer prototypes with discourse calibration, taking `max(heuristic,
//     semantic)` per input.
//   - FailMode: if `Enabled` is true and the model is unavailable, `"escalate"`
//     (default) or `"closed"` raises scores to at least `0.50` (pushing
//     `internal/session` into `ELEVATED` risk, with `"closed"` also returning
//     an error); `"open"` falls back to [HeuristicScore]. On startup failure,
//     only `"closed"` aborts [NewService].
//
// # Pinned model management
//
// `models.go` pins a single Model2Vec model (`minishlab/potion-base-8M`) by
// immutable HuggingFace commit revision, byte sizes, and SHA-256 digests for
// `model.safetensors` and `tokenizer.json`. [Pull] validates sizes and digests
// while streaming into atomic `0644` temporary files before `os.Rename`.
package detector
