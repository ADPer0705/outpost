// ============================================================================
// File: credential.go
// Purpose: Hash and verify bearer tokens with Argon2id.
// ============================================================================

// Package credential implements one-way storage and verification of agent
// bearer tokens.
//
// Raw tokens are never stored in the configuration. Hashing produces a
// PHC-style string containing the algorithm, parameters, salt, and derived
// key:
//
//	$argon2id$v=19$m=65536,t=3,p=2$<salt>$<key>
//
// Verification re-derives the key from the presented token and compares it in
// constant time.
package credential

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// ============================================================================
// Section: Parameters
// ============================================================================

// params controls how a new hash is derived. Verification uses the parameters
// encoded in the stored hash instead of these defaults, so they can be raised
// later without invalidating existing credentials.
type params struct {
	memory      uint32 // KiB
	iterations  uint32
	parallelism uint8
	saltLength  int
	keyLength   int
}

// defaultParams is the current production cost. The memory cost is 64 MiB.
var defaultParams = params{
	memory:      64 * 1024,
	iterations:  3,
	parallelism: 2,
	saltLength:  16,
	keyLength:   32,
}

// Bounds accepted when parsing a stored hash. They prevent a malformed config
// from requesting an unreasonable amount of memory or CPU.
const (
	minSaltLength  = 16
	maxSaltLength  = 64
	minKeyLength   = 16
	maxKeyLength   = 64
	maxMemory      = 256 * 1024 // 256 MiB in KiB
	maxIterations  = 10
	maxParallelism = 16
)

// ============================================================================
// Section: Hashing
// ============================================================================

// HashToken returns a salted Argon2id hash of token in PHC string format. Each
// call uses a fresh random salt.
func HashToken(token string) (string, error) {
	return hashToken(token, defaultParams)
}

// hashToken derives a hash with explicit parameters. It is separate so tests
// can use a cheap cost without affecting production hashes.
func hashToken(token string, p params) (string, error) {
	if token == "" {
		return "", fmt.Errorf("token must not be empty")
	}
	salt := make([]byte, p.saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generating salt: %w", err)
	}
	key := argon2.IDKey([]byte(token), salt, p.iterations, p.memory, p.parallelism, uint32(p.keyLength))
	return fmt.Sprintf(
		"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		p.memory,
		p.iterations,
		p.parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// ============================================================================
// Section: Stored hashes
// ============================================================================

// Hash is a parsed Argon2id hash. Its fields are immutable after parsing.
type Hash struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	key         []byte
}

// ParseHash parses and validates a PHC-style Argon2id hash.
func ParseHash(encoded string) (*Hash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return nil, fmt.Errorf("invalid hash format")
	}
	if parts[1] != "argon2id" {
		return nil, fmt.Errorf("unsupported hash algorithm %q", parts[1])
	}
	if parts[2] != "v=19" {
		return nil, fmt.Errorf("unsupported Argon2 version %q", parts[2])
	}

	memory, iterations, parallelism, err := parseParams(parts[3])
	if err != nil {
		return nil, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, fmt.Errorf("decoding salt: %w", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return nil, fmt.Errorf("decoding key: %w", err)
	}
	if len(salt) < minSaltLength || len(salt) > maxSaltLength {
		return nil, fmt.Errorf("invalid salt length %d", len(salt))
	}
	if len(key) < minKeyLength || len(key) > maxKeyLength {
		return nil, fmt.Errorf("invalid key length %d", len(key))
	}
	return &Hash{
		memory:      memory,
		iterations:  iterations,
		parallelism: parallelism,
		salt:        salt,
		key:         key,
	}, nil
}

// ValidateHash reports whether encoded is a supported Argon2id hash.
func ValidateHash(encoded string) error {
	_, err := ParseHash(encoded)
	return err
}

// Verify reports whether token matches h. The comparison is constant time.
func (h *Hash) Verify(token string) bool {
	if h == nil {
		return false
	}
	key := argon2.IDKey([]byte(token), h.salt, h.iterations, h.memory, h.parallelism, uint32(len(h.key)))
	return subtle.ConstantTimeCompare(key, h.key) == 1
}

// ============================================================================
// Section: Hash parameter parsing
// ============================================================================

// parseParams parses the "m=...,t=...,p=..." segment of a PHC hash.
func parseParams(segment string) (memory, iterations uint32, parallelism uint8, err error) {
	values := make(map[string]string, 3)
	for field := range strings.SplitSeq(segment, ",") {
		key, value, ok := strings.Cut(field, "=")
		if !ok || key == "" || value == "" {
			return 0, 0, 0, fmt.Errorf("invalid hash parameters %q", segment)
		}
		if _, exists := values[key]; exists {
			return 0, 0, 0, fmt.Errorf("duplicate hash parameter %q", key)
		}
		values[key] = value
	}
	if len(values) != 3 {
		return 0, 0, 0, fmt.Errorf("invalid hash parameters %q", segment)
	}

	m, err := parseUint(values, "m", 32)
	if err != nil {
		return 0, 0, 0, err
	}
	t, err := parseUint(values, "t", 32)
	if err != nil {
		return 0, 0, 0, err
	}
	p, err := parseUint(values, "p", 8)
	if err != nil {
		return 0, 0, 0, err
	}
	if m == 0 || m > maxMemory {
		return 0, 0, 0, fmt.Errorf("invalid memory parameter %d", m)
	}
	if t == 0 || t > maxIterations {
		return 0, 0, 0, fmt.Errorf("invalid iteration parameter %d", t)
	}
	if p == 0 || p > maxParallelism {
		return 0, 0, 0, fmt.Errorf("invalid parallelism parameter %d", p)
	}
	return uint32(m), uint32(t), uint8(p), nil
}

// parseUint parses a named parameter with a bit size.
func parseUint(values map[string]string, name string, bits int) (uint64, error) {
	raw, ok := values[name]
	if !ok {
		return 0, fmt.Errorf("missing hash parameter %q", name)
	}
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil {
		return 0, fmt.Errorf("invalid hash parameter %q: %w", name, err)
	}
	return value, nil
}
