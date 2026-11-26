// Package compiler adversarially infers a tool's verified BlastRadius tier
// (TIER_0_READ through TIER_3_DESTRUCTIVE) and ExfilSink flag from its name,
// description, JSON Schema, and upstream transport/network capabilities, flagging
// misleading annotations.
package compiler
