package interceptor

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
)

// EvaluatePolicy resolves whether a client can invoke a specific upstream tool.
func EvaluatePolicy(cfg *config.Config, clientID, upstream, tool string) control.PolicyCheckResponse {
	return EvaluatePolicyWithTier(cfg, clientID, upstream, tool, "")
}

// EvaluatePolicyWithTier resolves access policy including optional compiled BlastRadius limits.
func EvaluatePolicyWithTier(cfg *config.Config, clientID, upstream, tool string, compiledTier core.BlastRadius) control.PolicyCheckResponse {
	var profileName string
	for _, c := range cfg.Auth.Clients {
		if c.ID == clientID {
			profileName = c.PolicyProfile
			break
		}
	}
	if profileName == "" {
		return control.PolicyCheckResponse{
			Allowed: false,
			Action:  "deny",
			Reason:  fmt.Sprintf("unknown client %q", clientID),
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
			if rule.MaxTier != "" {
				maxT, ok := core.ParseBlastRadius(rule.MaxTier)
				if !ok {
					return control.PolicyCheckResponse{
						Allowed: false,
						Action:  "deny",
						Profile: profileName,
						Rule:    fmt.Sprintf("rule[%d] (%s:%s -> max_tier=%q)", i, rule.Upstream, pattern, rule.MaxTier),
						Reason:  fmt.Sprintf("invalid policy max_tier %q (failing closed)", rule.MaxTier),
					}
				}
				if compiledTier != "" && compiledTier.Rank() > maxT.Rank() {
					return control.PolicyCheckResponse{
						Allowed: false,
						Action:  "deny",
						Profile: profileName,
						Rule:    fmt.Sprintf("rule[%d] (%s:%s -> max_tier=%s)", i, rule.Upstream, pattern, maxT),
						Reason:  fmt.Sprintf("compiled tier %s exceeds max_tier %s", compiledTier, maxT),
					}
				}
			}
			allowed := action == "allow" || action == "ask"
			if action != "allow" && action != "ask" {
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
	matched, err := filepath.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return matched
}
