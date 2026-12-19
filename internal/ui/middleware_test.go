package ui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/ui"
)

func TestValidateLoopbackAddr(t *testing.T) {
	for _, valid := range []string{
		"127.0.0.1:0",
		"127.0.0.1:30001",
		"[::1]:0",
		"[::1]:30001",
		"localhost:0",
		"LOCALHOST:8080",
	} {
		if err := ui.ValidateLoopbackAddr(valid); err != nil {
			t.Fatalf("ValidateLoopbackAddr(%q) unexpected err: %v", valid, err)
		}
	}

	for _, invalid := range []string{
		"",
		":8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"10.0.0.1:8080",
		"192.168.1.5:30001",
		"example.com:8080",
		"127.0.0.1",
		"127.0.0.1:70000",
		"127.0.0.1:-1",
	} {
		if err := ui.ValidateLoopbackAddr(invalid); err == nil {
			t.Fatalf("ValidateLoopbackAddr(%q) expected error, got nil", invalid)
		}
	}
}

func startTestUIServer(t *testing.T, listenAddr string, svc *admin.Service) (*ui.Server, string) {
	t.Helper()
	assets := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html><body>OK</body></html>")},
		"assets/app.js":     {Data: []byte("console.log('ok');")},
		".keep":             {Data: []byte("")},
		"nested/.secretenv": {Data: []byte("SECRET=1")},
	}
	srv, err := ui.NewServer(svc, listenAddr, assets)
	if err != nil {
		t.Fatalf("ui.NewServer(%q): %v", listenAddr, err)
	}
	bound, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, bound
}

func exchangeSession(t *testing.T, baseURL string, srv *ui.Server) (*http.Cookie, string) {
	t.Helper()
	bootURL, err := srv.MintBootstrapURL()
	if err != nil {
		t.Fatalf("MintBootstrapURL: %v", err)
	}
	_, tok, ok := strings.Cut(bootURL, "#bootstrap=")
	if !ok || len(tok) != 64 {
		t.Fatalf("unexpected MintBootstrapURL: %q", bootURL)
	}

	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/auth/exchange", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/auth/exchange: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("exchange status=%d body=%s", resp.StatusCode, b)
	}
	var payload struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode exchange: %v", err)
	}
	if !payload.Authenticated || len(payload.CSRFToken) != 64 {
		t.Fatalf("unexpected exchange payload: %+v", payload)
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 || cookies[0].Name != ui.SessionCookieName || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}
	return cookies[0], payload.CSRFToken
}

func TestSecurityHeadersHostOriginCSRFAndBodyBounds(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "outpost.yaml")
	svc := admin.NewService(cfgPath, "", false, "1.0.0")
	srv, bound := startTestUIServer(t, "localhost:0", svc)
	_, port, _ := net.SplitHostPort(bound)
	localhostBase := "http://localhost:" + port
	ipBase := "http://" + bound

	// 1. Security headers verified on both static and API responses.
	for _, targetURL := range []string{localhostBase + "/", localhostBase + "/api/auth/session"} {
		resp, err := http.Get(targetURL)
		if err != nil {
			t.Fatalf("GET %s: %v", targetURL, err)
		}
		_ = resp.Body.Close()
		wantCSP := "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
		if got := resp.Header.Get("Content-Security-Policy"); got != wantCSP {
			t.Fatalf("%s CSP = %q, want %q", targetURL, got, wantCSP)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("%s X-Frame-Options = %q", targetURL, got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q", targetURL, got)
		}
		if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("%s Referrer-Policy = %q", targetURL, got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s Cache-Control = %q", targetURL, got)
		}
	}

	// 2. DNS rebinding Host header checks: evil.com rejected (403), wrong port rejected (403),
	// localhost:<boundPort> and boundAddr accepted.
	for _, badHost := range []string{"evil.com", "evil.com:" + port, "127.0.0.1:1"} {
		req, _ := http.NewRequest(http.MethodGet, ipBase+"/api/auth/session", nil)
		req.Host = badHost
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do badHost %q: %v", badHost, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Host %q status=%d, want 403", badHost, resp.StatusCode)
		}
	}

	// 3. Origin & Sec-Fetch-Site checks.
	reqOrigin, _ := http.NewRequest(http.MethodGet, localhostBase+"/api/auth/session", nil)
	reqOrigin.Header.Set("Origin", "https://evil.example")
	respOrigin, err := http.DefaultClient.Do(reqOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOrigin.Body.Close()
	if respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d, want 403", respOrigin.StatusCode)
	}

	reqFetch, _ := http.NewRequest(http.MethodGet, localhostBase+"/api/auth/session", nil)
	reqFetch.Header.Set("Sec-Fetch-Site", "cross-site")
	respFetch, err := http.DefaultClient.Do(reqFetch)
	if err != nil {
		t.Fatal(err)
	}
	_ = respFetch.Body.Close()
	if respFetch.StatusCode != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site=cross-site status=%d, want 403", respFetch.StatusCode)
	}

	// 4. Unauthenticated /api/* returns 401.
	respUnauth, err := http.Get(localhostBase + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/overview status=%d, want 401", respUnauth.StatusCode)
	}

	// 5. Bootstrap exchange Content-Type enforcement -> 415, replay -> 401.
	reqBadCT, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/auth/exchange", strings.NewReader(`{"token":"x"}`))
	reqBadCT.Header.Set("Content-Type", "text/plain")
	respBadCT, err := http.DefaultClient.Do(reqBadCT)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadCT.Body.Close()
	if respBadCT.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("exchange text/plain status=%d, want 415", respBadCT.StatusCode)
	}

	bootURL, _ := srv.MintBootstrapURL()
	_, tok, _ := strings.Cut(bootURL, "#bootstrap=")
	reqReplay, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/auth/exchange", strings.NewReader(`{"token":"`+tok+`"}`))
	reqReplay.Header.Set("Content-Type", "application/json")
	r1, _ := http.DefaultClient.Do(reqReplay)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first exchange status=%d, want 200", r1.StatusCode)
	}
	reqReplay2, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/auth/exchange", strings.NewReader(`{"token":"`+tok+`"}`))
	reqReplay2.Header.Set("Content-Type", "application/json")
	r2, _ := http.DefaultClient.Do(reqReplay2)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed exchange status=%d, want 401", r2.StatusCode)
	}

	// 6. Authenticated session: CSRF missing/wrong -> 403, wrong Content-Type -> 415, >4 MiB -> 413.
	cookie, csrf := exchangeSession(t, localhostBase, srv)

	// Check GET /api/auth/session returns authenticated: true + csrf_token.
	reqSess, _ := http.NewRequest(http.MethodGet, localhostBase+"/api/auth/session", nil)
	reqSess.AddCookie(cookie)
	respSess, _ := http.DefaultClient.Do(reqSess)
	var sessPayload struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrf_token"`
	}
	_ = json.NewDecoder(respSess.Body).Decode(&sessPayload)
	_ = respSess.Body.Close()
	if !sessPayload.Authenticated || sessPayload.CSRFToken != csrf {
		t.Fatalf("GET /api/auth/session = %+v", sessPayload)
	}

	// Missing CSRF on POST /api/init -> 403.
	reqNoCSRF, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/init", strings.NewReader(`{}`))
	reqNoCSRF.AddCookie(cookie)
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	respNoCSRF, _ := http.DefaultClient.Do(reqNoCSRF)
	_ = respNoCSRF.Body.Close()
	if respNoCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d, want 403", respNoCSRF.StatusCode)
	}

	// Wrong CSRF -> 403.
	reqBadCSRF, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/init", strings.NewReader(`{}`))
	reqBadCSRF.AddCookie(cookie)
	reqBadCSRF.Header.Set("Content-Type", "application/json")
	reqBadCSRF.Header.Set(ui.CSRFHeaderName, strings.Repeat("f", 64))
	respBadCSRF, _ := http.DefaultClient.Do(reqBadCSRF)
	_ = respBadCSRF.Body.Close()
	if respBadCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong CSRF status=%d, want 403", respBadCSRF.StatusCode)
	}

	// Wrong Content-Type on authenticated POST -> 415.
	reqWrongCT, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/init", strings.NewReader(`{}`))
	reqWrongCT.AddCookie(cookie)
	reqWrongCT.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWrongCT.Header.Set(ui.CSRFHeaderName, csrf)
	respWrongCT, _ := http.DefaultClient.Do(reqWrongCT)
	_ = respWrongCT.Body.Close()
	if respWrongCT.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong Content-Type status=%d, want 415", respWrongCT.StatusCode)
	}

	// Oversized body (> 4 MiB) -> 413.
	hugeBody := append([]byte(`{"raw_yaml":"`), bytes.Repeat([]byte("a"), 4*1024*1024+100)...)
	hugeBody = append(hugeBody, []byte(`"}`)...)
	reqHuge, _ := http.NewRequest(http.MethodPut, localhostBase+"/api/config/raw", bytes.NewReader(hugeBody))
	reqHuge.AddCookie(cookie)
	reqHuge.Header.Set("Content-Type", "application/json")
	reqHuge.Header.Set(ui.CSRFHeaderName, csrf)
	respHuge, _ := http.DefaultClient.Do(reqHuge)
	_ = respHuge.Body.Close()
	if respHuge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d, want 413", respHuge.StatusCode)
	}

	// 7. Logout revokes session & clears cookie.
	reqLogout, _ := http.NewRequest(http.MethodPost, localhostBase+"/api/auth/logout", strings.NewReader(`{}`))
	reqLogout.AddCookie(cookie)
	reqLogout.Header.Set("Content-Type", "application/json")
	reqLogout.Header.Set(ui.CSRFHeaderName, csrf)
	respLogout, _ := http.DefaultClient.Do(reqLogout)
	_ = respLogout.Body.Close()
	if respLogout.StatusCode != http.StatusOK {
		t.Fatalf("logout status=%d, want 200", respLogout.StatusCode)
	}

	reqAfterLogout, _ := http.NewRequest(http.MethodGet, localhostBase+"/api/overview", nil)
	reqAfterLogout.AddCookie(cookie)
	respAfterLogout, _ := http.DefaultClient.Do(reqAfterLogout)
	_ = respAfterLogout.Body.Close()
	if respAfterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after logout /api/overview status=%d, want 401", respAfterLogout.StatusCode)
	}

	// Direct httptest check for Server.Handler() when Host == localhost:<port>.
	rec := httptest.NewRecorder()
	rDirect := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	rDirect.Host = "localhost:" + port
	rDirect.Header.Set("Origin", "http://localhost:"+port)
	rDirect.Header.Set("Sec-Fetch-Site", "same-origin")
	srv.Handler().ServeHTTP(rec, rDirect)
	if rec.Code != http.StatusOK {
		t.Fatalf("direct same-origin localhost request status=%d, want 200", rec.Code)
	}
}
