// Package core defines zero-dependency domain types shared across Outpost.
//
// Every internal package may import core, while core imports nothing internal.
// It provides UpstreamState constants, interceptor Decision and DecisionAction
// types, BlastRadius and IFC Sensitivity/TrustLevel lattices, CallContext,
// JSONRPCMessage/JSONRPCError frames, security error codes, and RFC 8785 JCS
// JSON canonicalization.
package core
