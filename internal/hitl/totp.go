package hitl

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// === Constants ===============================================================

// Vault storage key and RFC 6238 step period for destructive-action TOTP.
const (
	// VaultTOTPKey is the reserved [secrets.Vault] key storing the operator's
	// Base32-encoded RFC 6238 TOTP secret. Used by `internal/cli` (`outpost
	// approval totp init`) and [Gate.Decide].
	VaultTOTPKey = "__outpost_totp_secret"
	totpPeriod   = 30 * time.Second
)

// === Secret & Code Generation ================================================

// GenerateTOTPSecret creates a random 160-bit unpadded Base32 secret for
// RFC 6238 TOTP second-factor verification.
//
// Called by `internal/cli` (`outpost approval totp init`) before persisting
// the secret to [secrets.Vault] under [VaultTOTPKey].
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// FormatOTPAuthURI returns an `otpauth://totp/...` provisioning URI (SHA-1,
// 6 digits, 30s period, issuer `"Outpost"`) suitable for authenticator apps or
// QR enrollment. Defaults blank account to `"admin"` and escapes both account
// and secret for URI safety.
//
// Called by `internal/cli` (`outpost approval totp init`).
func FormatOTPAuthURI(secret, account string) string {
	account = strings.TrimSpace(account)
	if account == "" {
		account = "admin"
	}
	return fmt.Sprintf(
		"otpauth://totp/Outpost:%s?secret=%s&issuer=Outpost&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(account),
		url.QueryEscape(strings.TrimSpace(secret)),
	)
}

// ComputeCode computes the 6-digit RFC 6238 SHA-1 TOTP code for the non-empty
// Base32 secret at timestamp now (must not be before the Unix epoch).
//
// Primarily used in tests and verification helpers.
func ComputeCode(secret string, now time.Time) (string, error) {
	if now.Unix() < 0 {
		return "", errors.New("TOTP timestamp before Unix epoch")
	}
	key, err := decodeBase32Secret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(now.Unix() / int64(totpPeriod.Seconds()))
	return hotp(key, counter), nil
}

// === Replay-Protected Verifier ===============================================

// ReplayProtectedVerifier validates 6-digit RFC 6238 SHA-1 TOTP codes within
// a `+-1` time-step (`+-30s`) clock-skew window while rejecting any code
// already accepted for the same time step.
//
// Constructed via [NewTOTPVerifier] and owned by [Gate] for second-factor
// verification in [Gate.Decide]. Safe for concurrent use and zero-value safe.
type ReplayProtectedVerifier struct {
	mu   sync.Mutex
	used map[string]int64
}

// NewTOTPVerifier returns an initialized [ReplayProtectedVerifier].
//
// Called by [NewGate] when constructing a [Gate].
func NewTOTPVerifier() *ReplayProtectedVerifier {
	return &ReplayProtectedVerifier{used: make(map[string]int64)}
}

// Verify validates that code is a 6-ASCII-digit TOTP token matching non-empty
// Base32 secret within `+-1` 30-second step of now, using constant-time
// comparison and recording accepted `(step, code)` pairs to block replay
// attacks. Expired replay entries older than 5 steps are pruned on each call.
//
// Called by [Gate.Decide] when approving a `RequiresOTP` suspension.
func (v *ReplayProtectedVerifier) Verify(secret, code string, now time.Time) error {
	if v == nil {
		return errors.New("TOTP verifier is nil")
	}
	code = strings.TrimSpace(code)
	if !isSixDigits(code) {
		return errors.New("TOTP code must be 6 digits")
	}
	if now.Unix() < 0 {
		return errors.New("TOTP timestamp before Unix epoch")
	}
	key, err := decodeBase32Secret(secret)
	if err != nil {
		return err
	}

	curStep := now.Unix() / int64(totpPeriod.Seconds())

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.used == nil {
		v.used = make(map[string]int64)
	}
	for k, step := range v.used {
		if step < curStep-5 {
			delete(v.used, k)
		}
	}

	for delta := int64(-1); delta <= 1; delta++ {
		step := curStep + delta
		if step < 0 {
			continue
		}
		expected := hotp(key, uint64(step))
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			replayKey := fmt.Sprintf("%d:%s", step, code)
			if _, seen := v.used[replayKey]; seen {
				return errors.New("TOTP code already used (replay rejected)")
			}
			v.used[replayKey] = step
			return nil
		}
	}
	return errors.New("invalid TOTP code")
}

// === Helpers =================================================================

// decodeBase32Secret normalizes case/padding and decodes a Base32 TOTP key.
func decodeBase32Secret(secret string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(secret))
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return nil, errors.New("TOTP secret is empty")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	if len(key) == 0 {
		return nil, errors.New("TOTP secret is empty")
	}
	return key, nil
}

// hotp implements RFC 4226 HMAC-SHA1 dynamic truncation for 6-digit codes.
func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset])&0x7f)<<24 |
		(int(sum[offset+1])&0xff)<<16 |
		(int(sum[offset+2])&0xff)<<8 |
		(int(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", codeInt%1_000_000)
}

// isSixDigits reports whether s consists exclusively of 6 ASCII digits.
func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
