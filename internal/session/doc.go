// Package session enforces the Lethal Trifecta information-flow-control (IFC)
// lattice and monotonic saturating context risk state machine
// (`CLEAN` -> `ELEVATED` -> `QUARANTINE`) across multi-turn MCP sessions.
//
// # Architecture role
//
// [Manager] implements Outpost's `session_fsm` stage inside the onion
// interceptor pipeline (`internal/interceptor`), keyed per `(ClientID, SessionID)`
// via [core.CallContext.SessionKey]:
//   - `internal/daemon`: constructs [Manager] via [NewManager], attaches
//     `detector.Service` as its [InjectionClassifier], wires
//     `taint.Store.ResetSession` as `onReset`, and exposes [Manager.List] /
//     [Manager.Reset] through the Unix control plane (`internal/control`).
//   - `internal/taint`: [Manager.OnResponse] reuses [taint.ExtractJSONText]
//     to flatten MCP response JSON payloads prior to prompt-injection scoring.
//
// # Lethal Trifecta & monotonic risk FSM
//
// Unlike short-window heuristics, session risk and IFC flags never decay over
// wall-clock time; state resets only on explicit operator reset ([Manager.Reset])
// or after 30 minutes of complete session inactivity (`sessionIdleEvictTTL`):
//   - **CLEAN** (`riskScore < 30`): normal operation, subject to the Lethal
//     Trifecta boolean gate and the post-untrusted `ExfilSink` call budget.
//   - **ELEVATED** (`30 <= riskScore < 70`): escalates any `ExfilSink` or
//     `TIER_1_WRITE`+ tool call to [core.ActionSuspend] (HITL approval).
//   - **QUARANTINE** (`riskScore >= 70`): revokes all `ExfilSink` and
//     `TIER_1_WRITE`+ capabilities with [core.ActionDeny]
//     ([core.ErrCodeAuthOrPolicy]).
//
// During [Manager.OnResponse], high-water `MaxSensitivityRead`,
// `UntrustedInputIngested`, a sliding window of up to 4 untrusted/semi-trusted
// chunks (2048 bytes each) for split-turn injection detection, ML injection
// classification scores, `sanitized_count`, and `lying_hint` labels feed into
// the saturating score formula.
//
// # Concurrency and contributor notes
//
// [Manager] is safe for concurrent use across request goroutines. The mutex
// is released while invoking [InjectionClassifier.ClassifyInjection] and when
// dispatching `onReset` callbacks.
package session
