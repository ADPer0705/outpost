package interceptor

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
)

// EvaluatePolicy resolves whether a client can invoke a specific upstream tool.
func EvaluatePolicy(cfg *config.Config, clientID, upstream, tool string) control.PolicyCheckResponse {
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
			Reason:  fmt.Sprintf("unknown client %q", clientID),
		}
	}

	profile, ok := cfg.Policies[profileName]
	if !ok {
		return control.PolicyCheckResponse{
			Allowed: false,
			Profile: profileName,
			Reason:  fmt.Sprintf("policy profile %q not defined", profileName),
		}
	}

	for i, rule := range profile.Rules {
		if !matchGlob(rule.Upstream, upstream) {
			continue
		}
		for _, pattern := range rule.Tools {
			if matchGlob(pattern, tool) {
				allowed := strings.EqualFold(rule.Action, "allow")
				return control.PolicyCheckResponse{
					Allowed: allowed,
					Profile: profileName,
					Rule:    fmt.Sprintf("rule[%d] (%s:%s -> %s)", i, rule.Upstream, pattern, rule.Action),
					Reason:  fmt.Sprintf("matched explicit %s rule", strings.ToLower(rule.Action)),
				}
			}
		}
	}

	defaultAllow := strings.EqualFold(profile.Default, "allow")
	return control.PolicyCheckResponse{
		Allowed: defaultAllow,
		Profile: profileName,
		Rule:    "default",
		Reason:  fmt.Sprintf("fell back to profile default (%s)", profile.Default),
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
