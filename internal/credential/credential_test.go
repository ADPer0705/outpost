// ============================================================================
// File: credential_test.go
// Purpose: Test Argon2id hashing, parsing, and verification.
// ============================================================================

package credential

import (
	"strings"
	"testing"
)

// testParams keeps tests fast while exercising the same PHC format as the
// production parameters.
var testParams = params{
	memory:      8 * 1024,
	iterations:  1,
	parallelism: 1,
	saltLength:  16,
	keyLength:   32,
}

// ============================================================================
// Section: Hashing and verification
// ============================================================================

// TestHashTokenVerify verifies correct and incorrect tokens.
func TestHashTokenVerify(t *testing.T) {
	encoded, err := hashToken("correct-token", testParams)
	if err != nil {
		t.Fatalf("hashToken: %v", err)
	}
	hash, err := ParseHash(encoded)
	if err != nil {
		t.Fatalf("ParseHash: %v", err)
	}
	if !hash.Verify("correct-token") {
		t.Fatal("correct token did not verify")
	}
	if hash.Verify("wrong-token") {
		t.Fatal("wrong token verified")
	}
}

// TestHashTokenUsesUniqueSalts verifies that identical tokens hash differently.
func TestHashTokenUsesUniqueSalts(t *testing.T) {
	first, err := hashToken("same-token", testParams)
	if err != nil {
		t.Fatalf("first hash: %v", err)
	}
	second, err := hashToken("same-token", testParams)
	if err != nil {
		t.Fatalf("second hash: %v", err)
	}
	if first == second {
		t.Fatal("hashes reused a salt")
	}
}

// TestHashTokenRejectsEmpty verifies that empty tokens are rejected.
func TestHashTokenRejectsEmpty(t *testing.T) {
	if _, err := hashToken("", testParams); err == nil {
		t.Fatal("expected an error for an empty token")
	}
}

// ============================================================================
// Section: Hash parsing
// ============================================================================

// TestParseHashRejectsMalformed verifies the supported PHC subset and bounds.
func TestParseHashRejectsMalformed(t *testing.T) {
	validSalt := "c2FsdHNhbHRzYWx0c2FsdA"                      // 16 bytes, raw base64
	validKey := "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5" // 32 bytes
	tests := []struct {
		name string
		hash string
	}{
		{name: "empty", hash: ""},
		{name: "not enough fields", hash: "$argon2id$v=19$m=65536,t=3,p=2$"},
		{name: "wrong algorithm", hash: "$argon2i$v=19$m=65536,t=3,p=2$" + validSalt + "$" + validKey},
		{name: "wrong version", hash: "$argon2id$v=18$m=65536,t=3,p=2$" + validSalt + "$" + validKey},
		{name: "bad salt", hash: "$argon2id$v=19$m=65536,t=3,p=2$!$" + validKey},
		{name: "short salt", hash: "$argon2id$v=19$m=65536,t=3,p=2$YQ$" + validKey},
		{name: "short key", hash: "$argon2id$v=19$m=65536,t=3,p=2$" + validSalt + "$YQ"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseHash(tt.hash); err == nil {
				t.Fatalf("ParseHash(%q) succeeded", tt.hash)
			}
		})
	}
}

// TestParseParamsBounds verifies parameter validation and duplicate handling.
func TestParseParamsBounds(t *testing.T) {
	tests := []struct {
		name    string
		segment string
	}{
		{name: "missing", segment: "m=65536,t=3"},
		{name: "duplicate", segment: "m=65536,m=65536,t=3,p=2"},
		{name: "unknown", segment: "m=65536,t=3,p=2,x=1"},
		{name: "zero memory", segment: "m=0,t=3,p=2"},
		{name: "huge memory", segment: "m=262145,t=3,p=2"},
		{name: "zero iterations", segment: "m=65536,t=0,p=2"},
		{name: "huge iterations", segment: "m=65536,t=11,p=2"},
		{name: "zero parallelism", segment: "m=65536,t=3,p=0"},
		{name: "huge parallelism", segment: "m=65536,t=3,p=17"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, _, err := parseParams(tt.segment); err == nil {
				t.Fatalf("parseParams(%q) succeeded", tt.segment)
			}
		})
	}
}

// TestValidateHash verifies the public validation wrapper.
func TestValidateHash(t *testing.T) {
	if err := ValidateHash(strings.Repeat("x", 10)); err == nil {
		t.Fatal("ValidateHash accepted malformed input")
	}
}
