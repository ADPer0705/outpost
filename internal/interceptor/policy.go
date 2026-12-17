package interceptor

import (
	"context"
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
)

// === Interceptor =============================================================

// PolicyInterceptor enforces per-client tool authorization rules and `max_tier`
// limits on `tools/call` requests via [EvaluatePolicyWithTier].
//
// Constructed via [NewPolicyInterceptor] and placed second in [Pipeline] by
// `internal/daemon` (after rate limiting and before argument inspection).
type PolicyInterceptor struct {
	getConfig ConfigProvider
}

// NewPolicyInterceptor returns a [PolicyInterceptor] that reads live policy
// profiles and client mappings from getConfig on each request.
//
// Called by `internal/daemon.New` and multiplexer/ingress tests.
func NewPolicyInterceptor(getConfig ConfigProvider) *PolicyInterceptor {
	return &PolicyInterceptor{getConfig: getConfig}
}

// Name returns `"policy"`, the interceptor stage identifier.
func (p *PolicyInterceptor) Name() string {
	return "policy"
}

// OnRequest authorizes `tools/call` requests against the calling client's
// [config.PolicyProfile] and compiled [core.BlastRadius], returning
// [core.ActionDeny] ([core.ErrCodeAuthOrPolicy]) on denied calls, missing
// policy config, or `max_tier` rules missing a compiled tier; returning
// [core.ActionSuspend] (`RequiresOTP` true for [core.Tier3Destructive]) on
// `"ask"` rules; or returning [core.ActionAllow] on allowed calls, nil calls,
// and non-`tools/call` methods.
func (p *PolicyInterceptor) OnRequest(
	_ context.Context,
	call *core.CallContext,
) core.Decision {
	if call == nil || call.Method != "tools/call" {
		return core.Decision{Action: core.ActionAllow}
	}
	if p == nil || p.getConfig == nil {
		return core.Decision{
			Action: core.ActionDeny,
			Reason: "policy interceptor misconfigured (failing closed)",
			Code:   core.ErrCodeAuthOrPolicy,
		}
	}

	res := evaluatePolicy(
		p.getConfig(),
		call.ClientID,
		call.UpstreamName,
		call.ToolName,
		call.CompiledTier,
		true,
	)
	if !res.Allowed {
		return core.Decision{
			Action: core.ActionDeny,
			Reason: res.Reason,
			Code:   core.ErrCodeAuthOrPolicy,
		}
	}
	switch res.Action {
	case "allow":
		return core.Decision{Action: core.ActionAllow}
	case "ask":
		tier, ok := core.ParseBlastRadius(string(call.CompiledTier))
		return core.Decision{
			Action:      core.ActionSuspend,
			Reason:      res.Reason,
			RequiresOTP: ok && tier == core.Tier3Destructive,
		}
	default:
		return core.Decision{
			Action: core.ActionDeny,
			Reason: fmt.Sprintf("unhandled policy verdict %q (failing closed)", res.Action),
			Code:   core.ErrCodeAuthOrPolicy,
		}
	}
}

// OnResponse is a no-op for [PolicyInterceptor] and always returns
// [core.ActionAllow].
func (p *PolicyInterceptor) OnResponse(
	_ context.Context,
	_ *core.CallContext,
	_ *core.JSONRPCMessage,
) core.Decision {
	return core.Decision{Action: core.ActionAllow}
}

// === Policy evaluation =======================================================

// EvaluatePolicy resolves whether clientID may invoke tool on upstream
// under the loaded [config.Config] without enforcing a compiled `max_tier` cap.
//
// Used by `internal/cli` (`outpost policy check`) for offline policy dry-runs;
// runtime enforcement paths call [EvaluatePolicyWithTier] or
// [PolicyInterceptor.OnRequest] so compiled [core.BlastRadius] limits apply.
func EvaluatePolicy(
	cfg *config.Config,
	clientID, upstream, tool string,
) control.PolicyCheckResponse {
	return evaluatePolicy(cfg, clientID, upstream, tool, "", false)
}

// EvaluatePolicyWithTier resolves policy for `(clientID, upstream, tool)`
// while enforcing optional compiled [core.BlastRadius] `max_tier` limits.
//
// Called by `internal/multiplexer` (`tools/list` capability filtering) and by
// [PolicyInterceptor.OnRequest] for runtime `tools/call` enforcement.
// Evaluates `profile.Rules` in declaration order using `*`/`?` glob matching
// (where `*` matches any sequence of runes including `/`) on `Upstream` and
// `Tools`, fails closed on nil config, empty targets, unknown clients, missing
// profiles, or invalid `max_tier`/`compiledTier` values, and falls back to
// `profile.Default` (`"deny"` if unrecognized). Note: `Allowed` is `true` for
// both `"allow"` and `"ask"`; inspect `Action` to distinguish HITL gating.
func EvaluatePolicyWithTier(
	cfg *config.Config,
	clientID, upstream, tool string,
	compiledTier core.BlastRadius,
) control.PolicyCheckResponse {
	return evaluatePolicy(cfg, clientID, upstream, tool, compiledTier, false)
}

// evaluatePolicy resolves access for `(clientID, upstream, tool)` against cfg,
// failing closed when requireTier is true and a matched `max_tier` rule lacks a
// compiled tier.
func evaluatePolicy(
	cfg *config.Config,
	clientID, upstream, tool string,
	compiledTier core.BlastRadius,
	requireTier bool,
) control.PolicyCheckResponse {
	if cfg == nil {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  "policy configuration is nil (failing closed)",
		}
	}
	if strings.TrimSpace(clientID) == "" {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  "client ID is empty (failing closed)",
		}
	}
	if strings.TrimSpace(upstream) == "" {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  "upstream name is empty (failing closed)",
		}
	}
	if strings.TrimSpace(tool) == "" {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  "tool name is empty (failing closed)",
		}
	}

	var (
		knownClient bool
		profileName string
	)
	for _, c := range cfg.Auth.Clients {
		if c.ID == clientID {
			knownClient = true
			profileName = strings.TrimSpace(c.PolicyProfile)
			break
		}
	}
	if !knownClient {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  fmt.Sprintf("unknown client %q", clientID),
		}
	}
	if profileName == "" {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  fmt.Sprintf("client %q has no policy profile", clientID),
		}
	}

	profile, ok := cfg.Policies[profileName]
	if !ok {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Profile: profileName,
			Reason:  fmt.Sprintf("policy profile %q not defined", profileName),
		}
	}

	for i, rule := range profile.Rules {
		upstreamPat := strings.TrimSpace(rule.Upstream)
		if upstreamPat == "" || !matchGlob(upstreamPat, upstream) {
			continue
		}
		for _, rawPattern := range rule.Tools {
			toolPat := strings.TrimSpace(rawPattern)
			if toolPat == "" || !matchGlob(toolPat, tool) {
				continue
			}
			if maxTierRaw := strings.TrimSpace(rule.MaxTier); maxTierRaw != "" {
				maxT, ok := core.ParseBlastRadius(maxTierRaw)
				if !ok {
					return control.PolicyCheckResponse{
						Allowed: false,
						Action:  "deny",
						Profile: profileName,
						Rule: fmt.Sprintf(
							"rule[%d] (%s:%s -> max_tier=%q)",
							i, upstreamPat, toolPat, rule.MaxTier,
						),
						Reason: fmt.Sprintf(
							"invalid policy max_tier %q (failing closed)",
							rule.MaxTier,
						),
					}
				}
				if compiledTier == "" {
					if requireTier {
						return control.PolicyCheckResponse{
							Allowed: false,
							Action:  "deny",
							Profile: profileName,
							Rule: fmt.Sprintf(
								"rule[%d] (%s:%s -> max_tier=%s)",
								i, upstreamPat, toolPat, maxT,
							),
							Reason: "missing compiled tier for max_tier rule (failing closed)",
						}
					}
				} else {
					actualT, ok := core.ParseBlastRadius(string(compiledTier))
					if !ok {
						return control.PolicyCheckResponse{
							Allowed: false,
							Action:  "deny",
							Profile: profileName,
							Rule: fmt.Sprintf(
								"rule[%d] (%s:%s -> max_tier=%s)",
								i, upstreamPat, toolPat, maxT,
							),
							Reason: fmt.Sprintf(
								"invalid compiled tier %q (failing closed)",
								compiledTier,
							),
						}
					}
					if actualT.Rank() > maxT.Rank() {
						return control.PolicyCheckResponse{
							Allowed: false,
							Action:  "deny",
							Profile: profileName,
							Rule: fmt.Sprintf(
								"rule[%d] (%s:%s -> max_tier=%s)",
								i, upstreamPat, toolPat, maxT,
							),
							Reason: fmt.Sprintf(
								"compiled tier %s exceeds max_tier %s",
								actualT, maxT,
							),
						}
					}
				}
			}

			action := strings.ToLower(strings.TrimSpace(rule.Action))
			switch action {
			case "allow", "ask", "deny":
				return control.PolicyCheckResponse{
					Allowed: action == "allow" || action == "ask",
					Action:  action,
					Profile: profileName,
					Rule:    fmt.Sprintf("rule[%d] (%s:%s -> %s)", i, upstreamPat, toolPat, action),
					Reason:  fmt.Sprintf("matched explicit %s rule", action),
				}
			default:
				return control.PolicyCheckResponse{
					Allowed: false,
					Action:  "deny",
					Profile: profileName,
					Rule:    fmt.Sprintf("rule[%d] (%s:%s -> deny)", i, upstreamPat, toolPat),
					Reason: fmt.Sprintf(
						"unrecognized policy rule action %q (failing closed)",
						rule.Action,
					),
				}
			}
		}
	}

	defaultAction := strings.ToLower(strings.TrimSpace(profile.Default))
	if defaultAction != "allow" && defaultAction != "ask" {
		defaultAction = "deny"
	}
	return control.PolicyCheckResponse{
		Allowed: defaultAction == "allow" || defaultAction == "ask",
		Action:  defaultAction,
		Profile: profileName,
		Rule:    "default",
		Reason:  fmt.Sprintf("fell back to profile default (%s)", defaultAction),
	}
}

// === Helpers =================================================================

// matchGlob reports whether value matches a rune-based glob pattern supporting
// `*` (matching any sequence of runes including `/`) and `?` (matching any
// single rune).
func matchGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	p := []rune(pattern)
	v := []rune(value)
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0

	for vi < len(v) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]) {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
