package authorization

import (
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestPolicyDefaultsToDeny(t *testing.T) {
	p := New(config.Authorization{Default: config.AuthorizationDeny})
	if p.Allowed(Agent("alice"), config.AuthorizationKindTool, "echo", "echo") {
		t.Fatal("empty policy allowed a tool")
	}
	if p.Allowed(Stdio(), config.AuthorizationKindServer, "echo", "") {
		t.Fatal("empty policy allowed server metadata")
	}
}

func TestAllowAndDenyPrecedence(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationDeny,
		Roles: map[string]*config.AuthorizationRole{
			"reader": {
				Allow: []config.AuthorizationRule{{
					Server: "echo",
					Kinds:  []string{config.AuthorizationKindTool},
					Names:  []string{"echo__*"},
				}},
				Deny: []config.AuthorizationRule{{
					Server: "echo",
					Kinds:  []string{config.AuthorizationKindTool},
					Names:  []string{"echo__secret"},
				}},
			},
		},
		Agents: map[string]*config.AuthorizationPrincipal{
			"alice": {
				Roles: []string{"reader"},
				Allow: []config.AuthorizationRule{{
					Server: "echo",
					Kinds:  []string{config.AuthorizationKindTool},
					Names:  []string{"echo__extra"},
				}},
			},
		},
	})
	alice := Agent("alice")
	if !p.Allowed(alice, config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("role allow did not apply")
	}
	if !p.Allowed(alice, config.AuthorizationKindTool, "echo", "echo__extra") {
		t.Fatal("direct allow did not apply")
	}
	if p.Allowed(alice, config.AuthorizationKindTool, "echo", "echo__secret") {
		t.Fatal("deny did not override allow")
	}
	if p.Allowed(alice, config.AuthorizationKindPrompt, "echo", "echo__greeting") {
		t.Fatal("kind filter did not apply")
	}
}

func TestPrincipalDefaultOverridesGlobal(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationAllow,
		Agents: map[string]*config.AuthorizationPrincipal{
			"locked": {Default: config.AuthorizationDeny},
		},
	})
	if !p.Allowed(Agent("open"), config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("global allow did not apply")
	}
	if p.Allowed(Agent("locked"), config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("principal deny did not override global allow")
	}
}

func TestWildcardExcludesOutpostBuiltins(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationDeny,
		Agents: map[string]*config.AuthorizationPrincipal{
			"alice": {Allow: []config.AuthorizationRule{{
				Server: "*",
				Kinds:  []string{config.AuthorizationKindTool},
			}}},
		},
	})
	alice := Agent("alice")
	if !p.Allowed(alice, config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("wildcard did not allow an upstream tool")
	}
	if p.Allowed(alice, config.AuthorizationKindTool, config.AuthorizationServerOutpost, "outpost_refresh") {
		t.Fatal("wildcard granted a built-in tool")
	}
}

func TestNamedRuleDoesNotGrantServerMetadata(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationDeny,
		Agents: map[string]*config.AuthorizationPrincipal{
			"alice": {Allow: []config.AuthorizationRule{{
				Server: "echo",
				Names:  []string{"echo__echo"},
			}}},
		},
	})
	if !p.Allowed(Agent("alice"), config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("named allow did not apply to the named tool")
	}
	if p.Allowed(Agent("alice"), config.AuthorizationKindServer, "echo", "") {
		t.Fatal("named allow widened into server metadata")
	}
}

func TestServerMetadataAndAllNames(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationDeny,
		Stdio: &config.AuthorizationPrincipal{
			Allow: []config.AuthorizationRule{{
				Server: "echo",
				Kinds:  []string{config.AuthorizationKindServer},
			}},
		},
		Anonymous: &config.AuthorizationPrincipal{
			Allow: []config.AuthorizationRule{{Server: "echo"}},
		},
	})
	if !p.Allowed(Stdio(), config.AuthorizationKindServer, "echo", "") {
		t.Fatal("server metadata was not allowed")
	}
	if !p.Allowed(Anonymous(), config.AuthorizationKindResource, "echo", "outpost://echo/echo://about") {
		t.Fatal("omitted kinds/names did not match all")
	}
}

func TestUnknownSubjectAlwaysDenied(t *testing.T) {
	p := New(config.Authorization{Default: config.AuthorizationAllow})
	if p.Allowed(Unknown(), config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("unknown subject fell through to allow")
	}
}

func TestInvalidPrincipalDefaultFailsClosed(t *testing.T) {
	p := New(config.Authorization{
		Default: config.AuthorizationAllow,
		Agents: map[string]*config.AuthorizationPrincipal{
			"alice": {Default: "bogus"},
		},
	})
	if p.Allowed(Agent("alice"), config.AuthorizationKindTool, "echo", "echo__echo") {
		t.Fatal("invalid principal default inherited global allow")
	}
}

func TestGlob(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"echo__echo", "echo__echo", true},
		{"echo__echo", "echo__echo2", false},
		{"echo__*", "echo__echo", true},
		{"echo__*", "echo__", true},
		{"*", "", true},
		{"*secret*", "echo__secret_tool", true},
		{"echo__a*b", "echo__ab", true},
		{"echo__a*b", "echo__axxxb", true},
		{"echo__a*b", "echo__axxxbc", false},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.value); got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
		}
	}
}
