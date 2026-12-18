// Package core defines zero-dependency domain types and canonicalization
// primitives shared across Outpost.
//
// # Architecture role
//
// Every internal package may import core, while core imports only the Go
// standard library. It serves as the shared vocabulary between ingress,
// interceptor, compiler, control, multiplexer, supervisor, session, taint,
// dlp, hitl, tofu, audit, and daemon packages.
//
// # Contents
//
//   - Lifecycle & verdicts: [UpstreamState], [DecisionAction], [Decision], and
//     JSON-RPC 2.0 / gateway security error codes
//     ([ErrCodeParse]..[ErrCodeBidirectional]).
//   - Capability & IFC lattices: [BlastRadius], [Sensitivity], [TrustLevel],
//     and [SessionRiskState] with ranking and parsing helpers.
//   - Request & wire types: [CallContext], [JSONRPCMessage], [JSONRPCError],
//     and [RequestMeta] context helpers.
//   - Canonicalization: [CanonicalizeJSON] implementing RFC 8785 (JCS) for
//     deterministic hashing and TOFU/signature verification.
package core
