// ============================================================================
// File: token.go
// Purpose: Generate and parse agent bearer tokens with an agent selector.
// ============================================================================

package credential

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// ============================================================================
// Section: Token format
// ============================================================================

// tokenPrefix identifies a structured Outpost token.
const tokenPrefix = "outpost."

// Token secrets are 256-bit random values.
const tokenSecretLength = 32

// minTokenSecretLength bounds decoded secrets accepted while parsing.
const minTokenSecretLength = 16

// MaxAgentNameLength bounds the name embedded in a token. Config validation
// applies the same limit.
const MaxAgentNameLength = 128

// maxTokenLength bounds parsing work on attacker-controlled input.
const maxTokenLength = 512

// NewToken returns a new bearer token for name and its agent selector. The
// token has the form:
//
//	outpost.<base64url(agent-name)>.<base64url(random-secret)>
//
// The agent selector lets the verifier choose one stored hash instead of trying
// every configured hash on each request. The secret is the only secret part.
func NewToken(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("agent name must not be empty")
	}
	if len(name) > MaxAgentNameLength {
		return "", fmt.Errorf("agent name must be at most %d bytes", MaxAgentNameLength)
	}
	secret := make([]byte, tokenSecretLength)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generating token secret: %w", err)
	}
	return formatToken(name, secret), nil
}

// formatToken joins an agent name and secret using the token wire format.
func formatToken(name string, secret []byte) string {
	return tokenPrefix +
		base64.RawURLEncoding.EncodeToString([]byte(name)) + "." +
		base64.RawURLEncoding.EncodeToString(secret)
}

// ParseToken extracts the agent name from a structured token. It returns false
// for opaque tokens or malformed values.
func ParseToken(token string) (name string, ok bool) {
	if len(token) == 0 || len(token) > maxTokenLength {
		return "", false
	}
	rest, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok {
		return "", false
	}
	encodedName, encodedSecret, ok := strings.Cut(rest, ".")
	if !ok || encodedName == "" || encodedSecret == "" {
		return "", false
	}
	rawName, err := base64.RawURLEncoding.DecodeString(encodedName)
	if err != nil || len(rawName) == 0 || len(rawName) > MaxAgentNameLength {
		return "", false
	}
	secret, err := base64.RawURLEncoding.DecodeString(encodedSecret)
	if err != nil || len(secret) < minTokenSecretLength {
		return "", false
	}
	return string(rawName), true
}
