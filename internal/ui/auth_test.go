package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSessionManagerBootstrapExchangeReplayTTLAndSessionIdleTTL(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	sm := NewSessionManager()
	sm.now = func() time.Time { return now }

	// Nil receiver guards.
	var nilSM *SessionManager
	if _, err := nilSM.MintBootstrapToken(); err == nil {
		t.Fatal("expected nil MintBootstrapToken error")
	}
	if _, _, err := nilSM.ExchangeBootstrap("abc"); err == nil {
		t.Fatal("expected nil ExchangeBootstrap error")
	}
	if _, ok := nilSM.ValidateSession("abc"); ok {
		t.Fatal("expected nil ValidateSession false")
	}
	nilSM.RevokeSession("abc")

	// Reject malformed bootstrap tokens.
	for _, bad := range []string{"", "short", strings.Repeat("G", 64), strings.Repeat("a", 63)} {
		if _, _, err := sm.ExchangeBootstrap(bad); err == nil {
			t.Fatalf("expected ExchangeBootstrap(%q) to fail", bad)
		}
	}

	// Mint + Exchange succeeds once, then replay fails.
	tok, err := sm.MintBootstrapToken()
	if err != nil {
		t.Fatalf("MintBootstrapToken: %v", err)
	}
	if len(tok) != BootstrapTokenBytes*2 {
		t.Fatalf("bootstrap token len = %d, want %d", len(tok), BootstrapTokenBytes*2)
	}
	sid, csrf, err := sm.ExchangeBootstrap(tok)
	if err != nil {
		t.Fatalf("ExchangeBootstrap: %v", err)
	}
	if len(sid) != BootstrapTokenBytes*2 || len(csrf) != BootstrapTokenBytes*2 {
		t.Fatalf("unexpected sid/csrf lengths: %d / %d", len(sid), len(csrf))
	}
	if _, _, err := sm.ExchangeBootstrap(tok); err == nil {
		t.Fatal("expected replay of consumed bootstrap token to fail")
	}

	// Expired bootstrap token (> 5m) fails.
	expiredTok, err := sm.MintBootstrapToken()
	if err != nil {
		t.Fatalf("MintBootstrapToken: %v", err)
	}
	now = now.Add(BootstrapTTL + time.Second)
	if _, _, err := sm.ExchangeBootstrap(expiredTok); err == nil {
		t.Fatal("expected expired bootstrap token to fail")
	}

	// Session sliding idle TTL: valid at 11h59m, refreshed, then expires after 12h+1s idle.
	tok2, err := sm.MintBootstrapToken()
	if err != nil {
		t.Fatal(err)
	}
	sid2, csrf2, err := sm.ExchangeBootstrap(tok2)
	if err != nil {
		t.Fatal(err)
	}

	now = now.Add(SessionIdleTTL - time.Minute)
	gotCSRF, ok := sm.ValidateSession(sid2)
	if !ok || gotCSRF != csrf2 {
		t.Fatalf("ValidateSession within idle TTL = (%q, %v)", gotCSRF, ok)
	}
	if !sm.ValidateCSRF(sid2, csrf2) {
		t.Fatal("ValidateCSRF expected true")
	}
	if sm.ValidateCSRF(sid2, "") || sm.ValidateCSRF(sid2, strings.Repeat("0", 64)) {
		t.Fatal("ValidateCSRF expected false on empty or mismatched token")
	}

	// Because ValidateSession refreshed lastUsed, advancing 11h59m still keeps it alive.
	now = now.Add(SessionIdleTTL - time.Minute)
	if _, ok := sm.ValidateSession(sid2); !ok {
		t.Fatal("expected sliding idle TTL refresh to keep session valid")
	}

	// Advancing > 12h without activity expires the session.
	now = now.Add(SessionIdleTTL + time.Second)
	if _, ok := sm.ValidateSession(sid2); ok {
		t.Fatal("expected session expired after 12h+1s idle")
	}

	// RevokeSession removes active session immediately.
	tok3, _ := sm.MintBootstrapToken()
	sid3, _, err := sm.ExchangeBootstrap(tok3)
	if err != nil {
		t.Fatal(err)
	}
	sm.RevokeSession(sid3)
	if _, ok := sm.ValidateSession(sid3); ok {
		t.Fatal("expected revoked session invalid")
	}
}

func TestSessionManagerCapAndConcurrency(t *testing.T) {
	sm := NewSessionManager()
	// Minting > maxBootstrapTokens caps active tokens and evicts oldest.
	var firstTok string
	for i := 0; i < maxBootstrapTokens+5; i++ {
		tok, err := sm.MintBootstrapToken()
		if err != nil {
			t.Fatalf("MintBootstrapToken: %v", err)
		}
		if i == 0 {
			firstTok = tok
		}
	}
	if _, _, err := sm.ExchangeBootstrap(firstTok); err == nil {
		t.Fatal("expected evicted oldest bootstrap token to be rejected")
	}

	// Concurrent exchanges under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := sm.MintBootstrapToken()
			if err != nil {
				return
			}
			sid, csrf, err := sm.ExchangeBootstrap(tok)
			if err != nil {
				return
			}
			_, _ = sm.ValidateSession(sid)
			_ = sm.ValidateCSRF(sid, csrf)
			sm.RevokeSession(sid)
		}()
	}
	wg.Wait()
}

func TestCookieHelpersAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	SetSessionCookie(rec, "abcd")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != SessionCookieName || c.Value != "abcd" || c.Path != "/" ||
		!c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != int(SessionIdleTTL.Seconds()) {
		t.Fatalf("unexpected SetSessionCookie attributes: %+v", c)
	}

	recClear := httptest.NewRecorder()
	ClearSessionCookie(recClear)
	cleared := recClear.Result().Cookies()[0]
	if cleared.Name != SessionCookieName || cleared.Value != "" ||
		!cleared.HttpOnly || cleared.SameSite != http.SameSiteStrictMode || cleared.MaxAge != -1 {
		t.Fatalf("unexpected ClearSessionCookie attributes: %+v", cleared)
	}
}
