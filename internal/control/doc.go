// Package control implements the Unix domain socket control plane server,
// HTTP-over-Unix client, and shared status, policy, TOFU, approval, and
// session view types.
//
// Server exposes daemon, upstream, audit-tail, TOFU, HITL approval, and session
// risk routes over a 0600 Unix socket backed by Controller.
package control
