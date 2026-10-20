// ============================================================================
// File: agent_test.go
// Purpose: Test bearer-token verification against configured hashes.
// ============================================================================

package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

// ============================================================================
// Section: Construction
// ============================================================================

// TestNewVerifierRejectsInvalidHash verifies that malformed hashes fail
// startup instead of silently disabling a credential.
func TestNewVerifierRejectsInvalidHash(t *testing.T) {
	cfg := config.Default()
	cfg.Agents = []config.Agent{{Name: "alice", TokenHash: "not-a-hash"}}
	if _, err := NewVerifier(cfg); err == nil {
		t.Fatal("expected an error for a malformed token hash")
	}
}

// TestVerifierDisabled verifies that no agents means authentication is not
// enforced.
func TestVerifierDisabled(t *testing.T) {
	v, err := NewVerifier(config.Default())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if v.Enabled() {
		t.Fatal("verifier should be disabled without agents")
	}
}

// ============================================================================
// Section: Verification
// ============================================================================

// TestVerifierAcceptsToken verifies a token generated for a configured agent.
func TestVerifierAcceptsToken(t *testing.T) {
	token, err := credential.NewToken("alice")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	hash, err := credential.HashToken(token)
	if err != nil {
		t.Fatalf("HashToken: %v", err)
	}
	cfg := config.Default()
	cfg.Agents = []config.Agent{{Name: "alice", TokenHash: hash}}

	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	info, err := v.Verify(context.Background(), token, nil)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if info.UserID != "alice" {
		t.Fatalf("UserID = %q, want alice", info.UserID)
	}
	if got := info.Extra["agent"]; got != "alice" {
		t.Fatalf("Extra[agent] = %v, want alice", got)
	}
}

// TestVerifierRejectsTokens covers wrong secrets, unknown agents, and malformed
// tokens.
func TestVerifierRejectsTokens(t *testing.T) {
	token, err := credential.NewToken("alice")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	hash, err := credential.HashToken(token)
	if err != nil {
		t.Fatalf("HashToken: %v", err)
	}
	cfg := config.Default()
	cfg.Agents = []config.Agent{{Name: "alice", TokenHash: hash}}
	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	other, err := credential.NewToken("alice")
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	tests := []struct {
		name  string
		token string
	}{
		{name: "wrong secret", token: other},
		{name: "unknown agent", token: mustToken(t, "bob")},
		{name: "opaque token", token: "not-a-structured-token"},
		{name: "empty", token: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), tt.token, nil); !errors.Is(err, auth.ErrInvalidToken) {
				t.Fatalf("Verify(%q) error = %v, want auth.ErrInvalidToken", tt.token, err)
			}
		})
	}
}

// mustToken generates a token for tests that cannot fail.
func mustToken(t *testing.T, name string) string {
	t.Helper()
	token, err := credential.NewToken(name)
	if err != nil {
		t.Fatalf("NewToken(%q): %v", name, err)
	}
	return token
}
