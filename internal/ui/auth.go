package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	// SessionCookieName is the HttpOnly session cookie storing the UI session ID.
	SessionCookieName = "outpost_ui_session"
	// CSRFHeaderName is the custom request header required on all /api/* mutations.
	CSRFHeaderName = "X-Outpost-CSRF"
	// BootstrapTTL is the validity window for a minted single-use bootstrap token.
	BootstrapTTL = 5 * time.Minute
	// SessionIdleTTL is the sliding idle expiration window for UI sessions.
	SessionIdleTTL = 12 * time.Hour
	// BootstrapTokenBytes is the byte length of CSPRNG bootstrap, session, and CSRF tokens.
	BootstrapTokenBytes = 32

	maxBootstrapTokens = 64
)

type bootstrapEntry struct {
	expiresAt time.Time
}

type sessionEntry struct {
	csrfToken string
	createdAt time.Time
	lastUsed  time.Time
}

// SessionManager manages single-use CSPRNG bootstrap tokens, HttpOnly UI
// sessions with sliding idle expiration, and per-session CSRF tokens.
type SessionManager struct {
	mu              sync.Mutex
	now             func() time.Time
	bootstrapTokens map[string]bootstrapEntry
	sessions        map[string]sessionEntry
}

// NewSessionManager creates a concurrency-safe SessionManager.
func NewSessionManager() *SessionManager {
	return &SessionManager{
		now:             time.Now,
		bootstrapTokens: make(map[string]bootstrapEntry),
		sessions:        make(map[string]sessionEntry),
	}
}

func (s *SessionManager) nowTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// MintBootstrapToken generates a single-use 64-hex CSPRNG bootstrap token with
// a 5-minute TTL.
func (s *SessionManager) MintBootstrapToken() (string, error) {
	if s == nil {
		return "", errors.New("session manager is nil")
	}
	token, err := randomHexToken(BootstrapTokenBytes)
	if err != nil {
		return "", err
	}

	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.bootstrapTokens == nil {
		s.bootstrapTokens = make(map[string]bootstrapEntry)
	}
	for k, entry := range s.bootstrapTokens {
		if now.After(entry.expiresAt) {
			delete(s.bootstrapTokens, k)
		}
	}
	for len(s.bootstrapTokens) >= maxBootstrapTokens {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, entry := range s.bootstrapTokens {
			if first || entry.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = entry.expiresAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.bootstrapTokens, oldestKey)
	}

	s.bootstrapTokens[token] = bootstrapEntry{expiresAt: now.Add(BootstrapTTL)}
	return token, nil
}

// ExchangeBootstrap atomically verifies and consumes a single-use bootstrap
// token in constant time and creates a new UI session with a paired CSRF token.
func (s *SessionManager) ExchangeBootstrap(token string) (sessionID, csrfToken string, err error) {
	if s == nil {
		return "", "", errors.New("session manager is nil")
	}
	if !isHexToken(token, BootstrapTokenBytes*2) {
		return "", "", errors.New("invalid bootstrap token")
	}

	now := s.nowTime()
	s.mu.Lock()
	var matched string
	for candidate, entry := range s.bootstrapTokens {
		if now.After(entry.expiresAt) {
			delete(s.bootstrapTokens, candidate)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) == 1 {
			matched = candidate
		}
	}
	if matched == "" {
		s.mu.Unlock()
		return "", "", errors.New("invalid or expired bootstrap token")
	}
	delete(s.bootstrapTokens, matched)
	s.pruneExpiredSessionsLocked(now)
	s.mu.Unlock()

	sessionID, err = randomHexToken(BootstrapTokenBytes)
	if err != nil {
		return "", "", err
	}
	csrfToken, err = randomHexToken(BootstrapTokenBytes)
	if err != nil {
		return "", "", err
	}

	s.mu.Lock()
	if s.sessions == nil {
		s.sessions = make(map[string]sessionEntry)
	}
	s.sessions[sessionID] = sessionEntry{
		csrfToken: csrfToken,
		createdAt: now,
		lastUsed:  now,
	}
	s.mu.Unlock()

	return sessionID, csrfToken, nil
}

// ValidateSession checks whether sessionID exists and is within SessionIdleTTL,
// refreshing its sliding last-used timestamp.
func (s *SessionManager) ValidateSession(sessionID string) (csrfToken string, ok bool) {
	if s == nil || !isHexToken(sessionID, BootstrapTokenBytes*2) {
		return "", false
	}
	now := s.nowTime()

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, exists := s.sessions[sessionID]
	if !exists {
		return "", false
	}
	if now.Sub(entry.lastUsed) > SessionIdleTTL {
		delete(s.sessions, sessionID)
		return "", false
	}
	entry.lastUsed = now
	s.sessions[sessionID] = entry
	return entry.csrfToken, true
}

// ValidateCSRF checks that sessionID is valid and provided matches the
// session's CSRF token using constant-time comparison.
func (s *SessionManager) ValidateCSRF(sessionID, provided string) bool {
	if provided == "" {
		return false
	}
	csrf, ok := s.ValidateSession(sessionID)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(csrf), []byte(provided)) == 1
}

// RevokeSession removes sessionID from active sessions.
func (s *SessionManager) RevokeSession(sessionID string) {
	if s == nil || sessionID == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
}

func (s *SessionManager) pruneExpiredSessionsLocked(now time.Time) {
	for id, entry := range s.sessions {
		if now.Sub(entry.lastUsed) > SessionIdleTTL {
			delete(s.sessions, id)
		}
	}
}

// SetSessionCookie writes the HttpOnly, SameSite=Strict UI session cookie.
func SetSessionCookie(w http.ResponseWriter, sessionID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(SessionIdleTTL.Seconds()),
		Secure:   false,
	})
}

// ClearSessionCookie expires and clears the UI session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   false,
	})
}

func randomHexToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func isHexToken(v string, wantLen int) bool {
	if len(v) != wantLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
