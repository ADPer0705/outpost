package broker

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func openTestVault(t *testing.T, entries map[string]string) *secrets.Vault {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "master.key")
	vp := filepath.Join(dir, "secrets.enc")
	if err := secrets.GenerateMasterKey(kp); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	vault, err := secrets.OpenVault(kp, vp)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, v := range entries {
		if err := vault.Set(k, v); err != nil {
			t.Fatalf("vault.Set(%q): %v", k, err)
		}
	}
	return vault
}

func TestOAuthBrokerRFC8707CachingAndNoRawPassthrough(t *testing.T) {
	vault := openTestVault(t, map[string]string{
		"oauth_secret": "super_client_secret",
	})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "client_credentials" ||
			r.FormValue("resource") != "https://mcp.example.com" ||
			r.FormValue("client_secret") != "super_client_secret" {
			http.Error(w, "invalid oauth form", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "brokered_tok_123",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	mgr := NewManager(vault)
	uCfg := config.UpstreamConfig{
		Transport:     "streamable_http",
		AllowLoopback: true,
		OAuth: &config.OAuthConfig{
			TokenURL:     srv.URL,
			ClientID:     "outpost-client",
			ClientSecret: "secret://oauth_secret",
			Resource:     "https://mcp.example.com",
			Scopes:       []string{"mcp:read"},
		},
	}

	prov := mgr.HeaderProvider("remote", uCfg)
	hdrs1, err := prov(context.Background())
	if err != nil || hdrs1["Authorization"] != "Bearer brokered_tok_123" {
		t.Fatalf("first HeaderProvider call failed: %+v, err=%v", hdrs1, err)
	}
	hdrs2, err := prov(context.Background())
	if err != nil || hdrs2["Authorization"] != "Bearer brokered_tok_123" {
		t.Fatalf("second HeaderProvider call failed: %+v, err=%v", hdrs2, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached token reuse (1 hit), got %d", hits.Load())
	}

	// Non-loopback http:// token endpoint must be rejected
	badCfg := uCfg
	badCfg.AllowLoopback = false
	if _, err := mgr.GetToken(context.Background(), "remote", badCfg); err == nil {
		t.Fatal("expected http:// token_url rejected when AllowLoopback=false")
	}
}

func TestOAuthBroker_GrantTypesAndVaultValidation(t *testing.T) {
	vault := openTestVault(t, map[string]string{
		"client_sec": "vault-client-secret",
		"subj_tok":   "vault-subject-token",
	})

	t.Run("token_exchange_and_explicit_client_credentials", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch r.FormValue("grant_type") {
			case "urn:ietf:params:oauth:grant-type:token-exchange":
				if r.FormValue("subject_token") != "vault-subject-token" ||
					r.FormValue("subject_token_type") !=
						"urn:ietf:params:oauth:token-type:access_token" ||
					r.FormValue("client_secret") != "vault-client-secret" ||
					r.FormValue("resource") != "https://api.example/mcp" ||
					r.FormValue("scope") != "read write" {
					http.Error(w, "bad token_exchange form", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "exchanged_tok",
					"token_type":   "bearer",
					"expires_in":   120,
				})
			case "client_credentials":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "cc_tok",
					"expires_in":   120,
				})
			default:
				http.Error(w, "unexpected grant_type", http.StatusBadRequest)
			}
		}))
		defer srv.Close()

		mgr := NewManager(vault)
		exCfg := config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientID:     "cid",
				ClientSecret: "secret://client_sec",
				GrantType:    "  TOKEN_EXCHANGE ",
				SubjectToken: "secret://subj_tok",
				Resource:     "https://api.example/mcp",
				Scopes:       []string{"read", "write"},
			},
		}
		tok, err := mgr.GetToken(context.Background(), "u1", exCfg)
		if err != nil || tok != "exchanged_tok" {
			t.Fatalf("token_exchange got tok=%q err=%v", tok, err)
		}

		ccCfg := config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientID:     "cid",
				ClientSecret: "secret://client_sec",
				GrantType:    "client_credentials",
			},
		}
		tok, err = mgr.GetToken(context.Background(), "u1", ccCfg)
		if err != nil || tok != "cc_tok" {
			t.Fatalf("client_credentials got tok=%q err=%v", tok, err)
		}
	})

	t.Run("errors_and_fail_closed_nil_vault", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Error(w, "should not be reached", http.StatusInternalServerError)
		}))
		defer srv.Close()

		mgr := NewManager(vault)
		// Missing subject_token on token_exchange
		if _, err := mgr.GetToken(context.Background(), "u1", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:  srv.URL,
				GrantType: "token_exchange",
			},
		}); err == nil || !strings.Contains(err.Error(), "subject_token") {
			t.Fatalf("expected missing subject_token error, got %v", err)
		}

		// Unsupported grant_type
		if _, err := mgr.GetToken(context.Background(), "u1", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:  srv.URL,
				GrantType: "implicit",
			},
		}); err == nil || !strings.Contains(err.Error(), "unsupported oauth grant_type") {
			t.Fatalf("expected unsupported grant_type error, got %v", err)
		}

		// Unresolved secret:// key
		if _, err := mgr.GetToken(context.Background(), "u1", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientSecret: "secret://does_not_exist",
			},
		}); err == nil {
			t.Fatal("expected error for unresolved secret reference")
		}

		// Fail closed when vault == nil and secret:// is configured
		noVaultMgr := NewManager(nil)
		if _, err := noVaultMgr.GetToken(context.Background(), "u1", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientSecret: "secret://client_sec",
			},
		}); err == nil || !strings.Contains(err.Error(), "initialized vault") {
			t.Fatalf("expected nil-vault secret:// error, got %v", err)
		}
		if _, err := noVaultMgr.GetToken(context.Background(), "u1", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				GrantType:    "token_exchange",
				SubjectToken: "secret://subj_tok",
			},
		}); err == nil || !strings.Contains(err.Error(), "initialized vault") {
			t.Fatalf("expected nil-vault subject_token secret:// error, got %v", err)
		}

		if hits.Load() != 0 {
			t.Fatalf(
				"expected 0 HTTP requests on pre-flight validation errors, got %d",
				hits.Load(),
			)
		}
	})
}

func TestOAuthBroker_TTLOverflowSkewAndCacheIsolation(t *testing.T) {
	var expiresIn atomic.Int64
	var seq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("tok_%d", n),
			"token_type":   "Bearer",
			"expires_in":   expiresIn.Load(),
		})
	}))
	defer srv.Close()

	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := base
	mgr := NewManager(nil)
	mgr.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curNow = curNow.Add(d)
		mu.Unlock()
	}

	uCfg := config.UpstreamConfig{
		AllowLoopback: true,
		OAuth: &config.OAuthConfig{
			TokenURL: srv.URL,
			ClientID: "c1",
			Resource: "https://mcp.example.com",
			Scopes:   []string{"s1"},
		},
	}

	// 1. expires_in > 5m is capped at 5m and refreshes at 4m50s (10s skew).
	expiresIn.Store(3600)
	tok1, err := mgr.GetToken(context.Background(), "u1", uCfg)
	if err != nil || tok1 != "tok_1" {
		t.Fatalf("got %q, %v", tok1, err)
	}
	advance(4*time.Minute + 49*time.Second)
	tok1b, err := mgr.GetToken(context.Background(), "u1", uCfg)
	if err != nil || tok1b != "tok_1" {
		t.Fatalf("expected cached tok_1 at +4m49s, got %q, %v", tok1b, err)
	}
	advance(1 * time.Second) // +4m50s -> within 10s skew of 5m expiry
	tok2, err := mgr.GetToken(context.Background(), "u1", uCfg)
	if err != nil || tok2 != "tok_2" {
		t.Fatalf("expected refreshed tok_2 at +4m50s, got %q, %v", tok2, err)
	}

	// 2. Shorter expires_in (60s) honored and refreshed at +50s.
	expiresIn.Store(60)
	uShort := uCfg
	shortOC := *uCfg.OAuth
	shortOC.ClientID = "c-short"
	uShort.OAuth = &shortOC
	tok3, err := mgr.GetToken(context.Background(), "u1", uShort)
	if err != nil || tok3 != "tok_3" {
		t.Fatalf("got %q, %v", tok3, err)
	}
	advance(49 * time.Second)
	if got, _ := mgr.GetToken(context.Background(), "u1", uShort); got != "tok_3" {
		t.Fatalf("expected cached tok_3 at +49s, got %q", got)
	}
	advance(1 * time.Second)
	if got, _ := mgr.GetToken(context.Background(), "u1", uShort); got != "tok_4" {
		t.Fatalf("expected refreshed tok_4 at +50s, got %q", got)
	}

	// 3. Huge expires_in (MaxInt64) must NOT overflow duration to negative.
	expiresIn.Store(math.MaxInt64)
	uHuge := uCfg
	hugeOC := *uCfg.OAuth
	hugeOC.ClientID = "c-huge"
	uHuge.OAuth = &hugeOC
	tok5, err := mgr.GetToken(context.Background(), "u1", uHuge)
	if err != nil || tok5 != "tok_5" {
		t.Fatalf("got %q, %v", tok5, err)
	}
	advance(1 * time.Minute)
	if got, _ := mgr.GetToken(context.Background(), "u1", uHuge); got != "tok_5" {
		t.Fatalf("expected cached tok_5 with MaxInt64 expires_in, got %q", got)
	}

	// 4. expires_in <= 10s succeeds without caching.
	expiresIn.Store(5)
	uNoCache := uCfg
	noCacheOC := *uCfg.OAuth
	noCacheOC.ClientID = "c-nocache"
	uNoCache.OAuth = &noCacheOC
	tok6, err := mgr.GetToken(context.Background(), "u1", uNoCache)
	if err != nil || tok6 != "tok_6" {
		t.Fatalf("got %q, %v", tok6, err)
	}
	tok7, err := mgr.GetToken(context.Background(), "u1", uNoCache)
	if err != nil || tok7 != "tok_7" {
		t.Fatalf("expected uncached fresh tok_7, got %q, %v", tok7, err)
	}

	// 5. Cache key isolates TokenURL/ClientID/Resource/Scopes for same
	// upstream, and sweeps expired entries.
	advance(10 * time.Minute) // expire all earlier cached entries
	expiresIn.Store(300)
	uSweep := uCfg
	sweepOC := *uCfg.OAuth
	sweepOC.Resource = "https://other.example"
	uSweep.OAuth = &sweepOC
	if _, err := mgr.GetToken(context.Background(), "u1", uSweep); err != nil {
		t.Fatalf("GetToken sweep failed: %v", err)
	}
	mgr.mu.Lock()
	cacheLen := len(mgr.cache)
	mgr.mu.Unlock()
	if cacheLen != 1 {
		t.Fatalf("expected expired cache entries swept leaving 1 entry, got %d", cacheLen)
	}
}

func TestOAuthBroker_SecurityAndResponseValidation(t *testing.T) {
	t.Run("url_scheme_host_and_loopback_validation", func(t *testing.T) {
		mgr := NewManager(nil)
		cases := []struct {
			name string
			cfg  config.UpstreamConfig
			want string
		}{
			{
				name: "missing_oauth",
				cfg:  config.UpstreamConfig{},
				want: "missing token_url",
			},
			{
				name: "missing_host",
				cfg: config.UpstreamConfig{
					OAuth: &config.OAuthConfig{TokenURL: "https://"},
				},
				want: "missing host",
			},
			{
				name: "ftp_scheme",
				cfg: config.UpstreamConfig{
					AllowLoopback: true,
					OAuth:         &config.OAuthConfig{TokenURL: "ftp://localhost/token"},
				},
				want: "must use https://",
			},
			{
				name: "non_loopback_http_even_with_allow_loopback",
				cfg: config.UpstreamConfig{
					AllowLoopback: true,
					OAuth:         &config.OAuthConfig{TokenURL: "http://auth.example.com/token"},
				},
				want: "only allowed for loopback hosts",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := mgr.GetToken(context.Background(), "u", tc.cfg)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got err=%v, want substring %q", err, tc.want)
				}
			})
		}
	})

	t.Run("loopback_host_matching", func(t *testing.T) {
		loopbacks := []string{
			"localhost",
			"localhost.",
			"localhost..",
			"sub.localhost.",
			"127.0.0.1",
			"::1",
			"::ffff:127.0.0.1",
			"::ffff:127.0.0.1%eth0",
		}
		for _, host := range loopbacks {
			if !isLoopbackHost(host) {
				t.Fatalf("expected isLoopbackHost(%q) = true", host)
			}
		}
		nonLoopbacks := []string{
			"",
			".",
			"10.0.0.1",
			"example.com",
			"notlocalhost",
		}
		for _, host := range nonLoopbacks {
			if isLoopbackHost(host) {
				t.Fatalf("expected isLoopbackHost(%q) = false", host)
			}
		}
	})

	t.Run("redirects_disallowed", func(t *testing.T) {
		var targetHits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "leaked"})
		}))
		defer target.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		defer redir.Close()

		mgr := NewManager(nil)
		_, err := mgr.GetToken(context.Background(), "u", config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     redir.URL,
				ClientSecret: "secret-should-not-redirect",
			},
		})
		if err == nil || !strings.Contains(err.Error(), "redirects are disallowed") {
			t.Fatalf("expected redirect rejection error, got %v", err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target was contacted %d times; expected 0", targetHits.Load())
		}
	})

	t.Run("https_with_custom_ca", func(t *testing.T) {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "tls_tok",
					"expires_in":   120,
				})
			},
		))
		defer tlsSrv.Close()

		caPath := filepath.Join(t.TempDir(), "ca.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: tlsSrv.Certificate().Raw,
		})
		if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
			t.Fatalf("WriteFile ca.pem: %v", err)
		}

		mgr := NewManager(nil)
		tok, err := mgr.GetToken(context.Background(), "u-tls", config.UpstreamConfig{
			AllowLoopback: true, // allows dialing 127.0.0.1 in SafeDialer
			TLS:           config.TLSConfig{CAFile: caPath},
			OAuth:         &config.OAuthConfig{TokenURL: tlsSrv.URL},
		})
		if err != nil || tok != "tls_tok" {
			t.Fatalf("HTTPS GetToken failed: tok=%q err=%v", tok, err)
		}
	})

	t.Run("response_validation_and_error_truncation", func(t *testing.T) {
		var mode atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				switch mode.Load() {
				case 0:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "tok",
						"token_type":   "DPoP",
					})
				case 1:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "tok\r\nEvil: 1",
						"token_type":   "Bearer",
					})
				case 2:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "   ",
					})
				case 3:
					_, _ = w.Write([]byte("{not-json"))
				case 4:
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte(strings.Repeat("E", 2048)))
				case 5:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "ok_tok",
						"token_type":   "",
					})
				case 6:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": "tok\x00evil",
						"token_type":   "Bearer",
					})
				}
			},
		))
		defer srv.Close()

		mgr := NewManager(nil)
		cfg := func(cid string) config.UpstreamConfig {
			return config.UpstreamConfig{
				AllowLoopback: true,
				OAuth: &config.OAuthConfig{
					TokenURL: srv.URL,
					ClientID: cid,
				},
			}
		}

		mode.Store(0)
		_, err := mgr.GetToken(context.Background(), "u", cfg("0"))
		if err == nil || !strings.Contains(err.Error(), "unsupported oauth token_type") {
			t.Fatalf("expected unsupported token_type error, got %v", err)
		}
		mode.Store(1)
		_, err = mgr.GetToken(context.Background(), "u", cfg("1"))
		if err == nil || !strings.Contains(err.Error(), "invalid oauth token response") {
			t.Fatalf("expected CRLF token rejection, got %v", err)
		}
		mode.Store(2)
		_, err = mgr.GetToken(context.Background(), "u", cfg("2"))
		if err == nil || !strings.Contains(err.Error(), "invalid oauth token response") {
			t.Fatalf("expected blank token rejection, got %v", err)
		}
		mode.Store(3)
		_, err = mgr.GetToken(context.Background(), "u", cfg("3"))
		if err == nil || !strings.Contains(err.Error(), "invalid oauth token response") {
			t.Fatalf("expected malformed json rejection, got %v", err)
		}
		mode.Store(4)
		_, err = mgr.GetToken(context.Background(), "u", cfg("4"))
		if err == nil ||
			len(err.Error()) > maxErrorSnippetBytes+64 ||
			!strings.HasSuffix(err.Error(), "...") {
			t.Fatalf(
				"expected truncated HTTP error snippet, got len=%d err=%v",
				len(fmt.Sprint(err)),
				err,
			)
		}
		mode.Store(5)
		tok, err := mgr.GetToken(context.Background(), "u", cfg("5"))
		if err != nil || tok != "ok_tok" {
			t.Fatalf("expected empty token_type accepted, got tok=%q err=%v", tok, err)
		}
		mode.Store(6)
		_, err = mgr.GetToken(context.Background(), "u", cfg("6"))
		if err == nil || !strings.Contains(err.Error(), "invalid oauth token response") {
			t.Fatalf("expected NUL token rejection, got %v", err)
		}
	})
}

func TestOAuthBroker_ReloadRaceIsolationAndConcurrency(t *testing.T) {
	t.Run("set_vault_prevents_inflight_stale_cache_write", func(t *testing.T) {
		v1 := openTestVault(t, map[string]string{"sec": "secret-v1"})
		v2 := openTestVault(t, map[string]string{"sec": "secret-v2"})

		inFlightEntered := make(chan struct{})
		releaseInFlight := make(chan struct{})
		var firstDone atomic.Bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			sec := r.FormValue("client_secret")
			if sec == "secret-v1" && firstDone.CompareAndSwap(false, true) {
				close(inFlightEntered)
				<-releaseInFlight
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-for-" + sec,
				"token_type":   "Bearer",
				"expires_in":   300,
			})
		}))
		defer srv.Close()

		mgr := NewManager(v1)
		uCfg := config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientID:     "c1",
				ClientSecret: "secret://sec",
			},
		}

		resCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			tok, err := mgr.GetToken(context.Background(), "remote", uCfg)
			resCh <- tok
			errCh <- err
		}()

		<-inFlightEntered
		mgr.SetVault(v2)
		close(releaseInFlight)

		if err := <-errCh; err != nil {
			t.Fatalf("in-flight GetToken err=%v", err)
		}
		if tok := <-resCh; tok != "tok-for-secret-v1" {
			t.Fatalf("unexpected in-flight token: %q", tok)
		}

		// Cache must NOT have retained tok-for-secret-v1; next call must mint
		// with v2.
		tok2, err := mgr.GetToken(context.Background(), "remote", uCfg)
		if err != nil || tok2 != "tok-for-secret-v2" {
			t.Fatalf("expected tok-for-secret-v2 after SetVault, got %q, err=%v", tok2, err)
		}
	})

	t.Run("header_provider_snapshots_config_and_nil_guards", func(t *testing.T) {
		var nilMgr *Manager
		nilProvider := nilMgr.HeaderProvider("u", config.UpstreamConfig{
			OAuth: &config.OAuthConfig{TokenURL: "https://example.com/tok"},
		})
		if nilProvider != nil {
			t.Fatal("expected nil HeaderProvider on nil Manager")
		}
		nilMgr.SetVault(nil)
		_, err := nilMgr.GetToken(
			context.Background(),
			"u",
			config.UpstreamConfig{},
		)
		if err == nil {
			t.Fatal("expected error on nil Manager.GetToken")
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": r.FormValue("scope"),
				"expires_in":   120,
			})
		}))
		defer srv.Close()

		zeroMgr := &Manager{}
		scopes := []string{"a", "b"}
		uCfg := config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL: srv.URL,
				Scopes:   scopes,
			},
		}
		prov := zeroMgr.HeaderProvider("u", uCfg)
		if prov == nil {
			t.Fatal("expected non-nil HeaderProvider")
		}
		// Mutate caller's struct and slice after HeaderProvider returns.
		uCfg.OAuth.Scopes[0] = "mutated"
		uCfg.OAuth.TokenURL = "https://bad.invalid"

		hdrs, err := prov(nil)
		if err != nil || hdrs["Authorization"] != "Bearer a b" {
			t.Fatalf("expected snapshotted scopes 'a b' with nil ctx, got %+v err=%v", hdrs, err)
		}
	})

	t.Run("concurrent_get_token_and_set_vault", func(t *testing.T) {
		v1 := openTestVault(t, map[string]string{"sec": "s1"})
		v2 := openTestVault(t, map[string]string{"sec": "s2"})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-" + r.FormValue("client_secret"),
				"token_type":   "Bearer",
				"expires_in":   60,
			})
		}))
		defer srv.Close()

		mgr := NewManager(v1)
		uCfg := config.UpstreamConfig{
			AllowLoopback: true,
			OAuth: &config.OAuthConfig{
				TokenURL:     srv.URL,
				ClientID:     "cid",
				ClientSecret: "secret://sec",
			},
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 32)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if idx%5 == 0 {
					mgr.SetVault(v2)
				}
				tok, err := mgr.GetToken(context.Background(), "u", uCfg)
				if err != nil {
					errCh <- err
					return
				}
				if tok != "tok-s1" && tok != "tok-s2" {
					errCh <- fmt.Errorf("unexpected token %q", tok)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent error: %v", err)
		}
	})
}
