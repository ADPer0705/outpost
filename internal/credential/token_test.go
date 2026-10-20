// ============================================================================
// File: token_test.go
// Purpose: Test structured agent token generation and parsing.
// ============================================================================

package credential

import (
	"strings"
	"testing"
)

// ============================================================================
// Section: Token generation
// ============================================================================

// TestNewToken verifies format, agent selection, and uniqueness.
func TestNewToken(t *testing.T) {
	first, err := NewToken("alice")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	second, err := NewToken("alice")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if first == second {
		t.Fatal("generated duplicate tokens")
	}
	if !strings.HasPrefix(first, tokenPrefix) {
		t.Fatalf("token %q lacks prefix %q", first, tokenPrefix)
	}
	name, ok := ParseToken(first)
	if !ok || name != "alice" {
		t.Fatalf("ParseToken(%q) = %q, %v", first, name, ok)
	}
}

// TestNewTokenRejectsInvalidName verifies that selectors are non-empty and
// bounded so every generated token fits the wire format.
func TestNewTokenRejectsInvalidName(t *testing.T) {
	if _, err := NewToken(""); err == nil {
		t.Fatal("expected an error for an empty agent name")
	}
	if _, err := NewToken(strings.Repeat("a", MaxAgentNameLength+1)); err == nil {
		t.Fatal("expected an error for an overlong agent name")
	}
}

// ============================================================================
// Section: Token parsing
// ============================================================================

// TestParseTokenRejectsMalformed verifies opaque and invalid token handling.
func TestParseTokenRejectsMalformed(t *testing.T) {
	tests := []struct {
		name  string
		token string
	}{
		{name: "empty", token: ""},
		{name: "opaque", token: "some-opaque-token"},
		{name: "missing secret", token: tokenPrefix + "YWxpY2U."},
		{name: "missing name", token: tokenPrefix + ".c2VjcmV0"},
		{name: "bad name", token: tokenPrefix + "!." + strings.Repeat("a", 43)},
		{name: "short secret", token: tokenPrefix + "YWxpY2U." + "YQ"},
		{name: "too long", token: strings.Repeat("a", maxTokenLength+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := ParseToken(tt.token); ok {
				t.Fatalf("ParseToken(%q) succeeded", tt.token)
			}
		})
	}
}
