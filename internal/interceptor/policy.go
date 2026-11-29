package interceptor

import (
	"fmt"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
)

// EvaluatePolicy resolves whether clientID may invoke tool on upstream
// under the loaded [config.Config] without enforcing a compiled `max_tier` cap.
//
// Used by `internal/cli` (`outpost policy check`) for offline policy dry-runs;
// runtime enforcement paths call [EvaluatePolicyWithTier] so compiled
// [core.BlastRadius] limits are checked.
func EvaluatePolicy(cfg *config.Config, clientID, upstream, tool string) control.PolicyCheckResponse {
	return EvaluatePolicyWithTier(cfg, clientID, upstream, tool, "")
}

// EvaluatePolicyWithTier resolves access policy for `(clientID, upstream, tool)`
// while enforcing optional compiled [core.BlastRadius] `max_tier` limits.
//
// Called online by [PolicyInterceptor.OnRequest] (on `tools/call`) and by
// `internal/multiplexer` (`tools/list` capability filtering). Evaluates
// `profile.Rules` in declaration order using `*`/`?` glob matching (where `*`
// matches any sequence of runes including `/`) on `Upstream` and `Tools`, fails
// closed on nil config, unknown clients, missing/undefined policy profiles, or
// invalid `max_tier`/`compiledTier` strings, and falls back to `profile.Default`
// (`"deny"` if unrecognized). Note: `PolicyCheckResponse.Allowed` is `true` for
// both `"allow"` and `"ask"` actions; inspect `Action` to distinguish HITL
// gating.
func EvaluatePolicyWithTier(cfg *config.Config, clientID, upstream, tool string, compiledTier core.BlastRadius) control.PolicyCheckResponse {
	if cfg == nil {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  "policy configuration is nil (failing closed)",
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
		if !matchGlob(rule.Upstream, upstream) {
			continue
		}
		for _, pattern := range rule.Tools {
			if !matchGlob(pattern, tool) {
				continue
			}
			action := strings.ToLower(strings.TrimSpace(rule.Action))
			if maxTierRaw := strings.TrimSpace(rule.MaxTier); maxTierRaw != "" {
				maxT, ok := core.ParseBlastRadius(maxTierRaw)
				if !ok {
					return control.PolicyCheckResponse{
						Allowed: false,
						Action:  "deny",
						Profile: profileName,
						Rule:    fmt.Sprintf("rule[%d] (%s:%s -> max_tier=%q)", i, rule.Upstream, pattern, rule.MaxTier),
						Reason:  fmt.Sprintf("invalid policy max_tier %q (failing closed)", rule.MaxTier),
					}
				}
				if compiledTier != "" {
					actualT, ok := core.ParseBlastRadius(string(compiledTier))
					if !ok {
						return control.PolicyCheckResponse{
							Allowed: false,
							Action:  "deny",
							Profile: profileName,
							Rule:    fmt.Sprintf("rule[%d] (%s:%s -> max_tier=%s)", i, rule.Upstream, pattern, maxT),
							Reason:  fmt.Sprintf("invalid compiled tier %q (failing closed)", compiledTier),
						}
					}
					if actualT.Rank() > maxT.Rank() {
						return control.PolicyCheckResponse{
							Allowed: false,
							Action:  "deny",
							Profile: profileName,
							Rule:    fmt.Sprintf("rule[%d] (%s:%s -> max_tier=%s)", i, rule.Upstream, pattern, maxT),
							Reason:  fmt.Sprintf("compiled tier %s exceeds max_tier %s", actualT, maxT),
						}
					}
				}
			}
			allowed := action == "allow" || action == "ask"
			if !allowed {
				action = "deny"
			}
			return control.PolicyCheckResponse{
				Allowed: allowed,
				Action:  action,
				Profile: profileName,
				Rule:    fmt.Sprintf("rule[%d] (%s:%s -> %s)", i, rule.Upstream, pattern, action),
				Reason:  fmt.Sprintf("matched explicit %s rule", action),
			}
		}
	}

	defaultAction := strings.ToLower(strings.TrimSpace(profile.Default))
	if defaultAction != "allow" && defaultAction != "ask" {
		defaultAction = "deny"
	}
	defaultAllow := defaultAction == "allow" || defaultAction == "ask"
	return control.PolicyCheckResponse{
		Allowed: defaultAllow,
		Action:  defaultAction,
		Profile: profileName,
		Rule:    "default",
		Reason:  fmt.Sprintf("fell back to profile default (%s)", defaultAction),
	}
}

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
