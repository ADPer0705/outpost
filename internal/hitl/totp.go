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
	"strings"
	"sync"
	"time"
)

const (
	VaultTOTPKey = "__outpost_totp_secret"
	totpPeriod   = 30 * time.Second
)

// GenerateTOTPSecret creates a random 160-bit Base32 secret (no padding) for RFC 6238 TOTP.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// FormatOTPAuthURI returns a standard provisioning URI for authenticator apps.
func FormatOTPAuthURI(secret, account string) string {
	if account == "" {
		account = "admin"
	}
	return fmt.Sprintf("otpauth://totp/Outpost:%s?secret=%s&issuer=Outpost&algorithm=SHA1&digits=6&period=30", account, secret)
}

// ComputeCode computes the 6-digit RFC 6238 TOTP code for secret at timestamp now.
func ComputeCode(secret string, now time.Time) (string, error) {
	clean := strings.ToUpper(strings.TrimSpace(secret))
	clean = strings.TrimRight(clean, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	counter := uint64(now.Unix() / int64(totpPeriod.Seconds()))
	return hotp(key, counter), nil
}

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

// ReplayProtectedVerifier validates 6-digit TOTP codes with +-1 step skew
// while rejecting replayed (already used) codes.
type ReplayProtectedVerifier struct {
	mu   sync.Mutex
	used map[string]int64
}

func NewTOTPVerifier() *ReplayProtectedVerifier {
	return &ReplayProtectedVerifier{used: make(map[string]int64)}
}

func (v *ReplayProtectedVerifier) Verify(secret, code string, now time.Time) error {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return errors.New("TOTP code must be 6 digits")
	}
	clean := strings.ToUpper(strings.TrimSpace(secret))
	clean = strings.TrimRight(clean, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}

	curStep := now.Unix() / int64(totpPeriod.Seconds())

	v.mu.Lock()
	defer v.mu.Unlock()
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
