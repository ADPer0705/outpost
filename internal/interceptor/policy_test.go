package interceptor

import (
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestEvaluatePolicy(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Clients: []config.ClientConfig{
				{ID: "agent-a", PolicyProfile: "restricted"},
			},
		},
		Policies: map[string]config.PolicyProfile{
			"restricted": {
				Default: "deny",
				Rules: []config.PolicyRule{
					{Upstream: "github", Tools: []string{"delete_*"}, Action: "deny"},
					{Upstream: "github", Tools: []string{"*"}, Action: "allow"},
					{Upstream: "fs", Tools: []string{"read_*", "list_*"}, Action: "allow"},
				},
			},
		},
	}

	cases := []struct {
		client   string
		upstream string
		tool     string
		want     bool
	}{
		{"agent-a", "github", "search_code", true},
		{"agent-a", "github", "delete_repo", false}, // first-rule deny wins over wildcard allow
		{"agent-a", "fs", "read_file", true},
		{"agent-a", "fs", "write_file", false}, // falls back to default deny
		{"unknown", "fs", "read_file", false},  // unknown client denied
	}

	for _, tc := range cases {
		res := EvaluatePolicy(cfg, tc.client, tc.upstream, tc.tool)
		if res.Allowed != tc.want {
			t.Errorf("EvaluatePolicy(%s, %s, %s) = %v (%s), want %v",
				tc.client, tc.upstream, tc.tool, res.Allowed, res.Reason, tc.want)
		}
	}
}
