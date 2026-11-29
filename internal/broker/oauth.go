package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

const maxCachedTokenTTL = 5 * time.Minute

type cachedToken struct {
	accessToken string
	tokenType   string
	expiresAt   time.Time
}

// Manager mints and caches short-lived, RFC 8707 audience-bound OAuth 2.1
// tokens for remote MCP upstreams without ever forwarding inbound client
// tokens.
//
// Constructed by `internal/daemon` via [NewManager], wired into HTTP
// upstreams via [Manager.HeaderProvider], and safe for concurrent use.
type Manager struct {
	vault *secrets.Vault
	now   func() time.Time

	mu    sync.Mutex
	cache map[string]cachedToken
}

// NewManager returns a [Manager] backed by vault for resolving `secret://`
// OAuth credentials (`ClientSecret` and `SubjectToken`).
//
// Called by `internal/daemon.New` at startup.
func NewManager(vault *secrets.Vault) *Manager {
	return &Manager{
		vault: vault,
		now:   time.Now,
		cache: make(map[string]cachedToken),
	}
}

// SetVault replaces the active [secrets.Vault] and flushes all cached access
// tokens so subsequent requests re-resolve credentials from the reloaded vault.
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or `POST /v1/reload`.
func (m *Manager) SetVault(v *secrets.Vault) {
	m.mu.Lock()
	m.vault = v
	m.cache = make(map[string]cachedToken)
	m.mu.Unlock()
}

// HeaderProvider returns a [transport.HeaderProvider] closure that injects a
// freshly minted or cached `Authorization: Bearer <token>` header for an
// OAuth-configured upstream, or `nil` when OAuth is not configured.
//
// Called by `internal/daemon` inside its `TransportFactory` and registered on
// [transport.StreamableHTTPTransport] via `SetHeaderProvider`.
func (m *Manager) HeaderProvider(upstream string, uCfg config.UpstreamConfig) transport.HeaderProvider {
	if uCfg.OAuth == nil || uCfg.OAuth.TokenURL == "" {
		return nil
	}
	return func(ctx context.Context) (map[string]string, error) {
		tok, err := m.GetToken(ctx, upstream, uCfg)
		if err != nil {
			return nil, err
		}
		return map[string]string{"Authorization": "Bearer " + tok}, nil
	}
}

// GetToken returns a cached OAuth 2.1 access token for upstream when valid (with
// at least 10 seconds remaining before expiry) or mints a new token from
// `uCfg.OAuth.TokenURL`.
//
// Called by [Manager.HeaderProvider] on each outbound `StreamableHTTPTransport.Send`
// and directly in tests. Resolves `secret://` references via [secrets.Vault],
// enforces `https://` (unless `uCfg.AllowLoopback` is set), dials via
// [transport.NewSafeDialer] and [transport.BuildTLSConfig], caps cached TTL at
// 5 minutes, and runs HTTP calls outside `m.mu`.
func (m *Manager) GetToken(ctx context.Context, upstream string, uCfg config.UpstreamConfig) (string, error) {
	if uCfg.OAuth == nil || uCfg.OAuth.TokenURL == "" {
		return "", errors.New("oauth config missing token_url")
	}

	oc := uCfg.OAuth
	parsedURL, err := url.Parse(oc.TokenURL)
	if err != nil {
		return "", fmt.Errorf("parse oauth token_url: %w", err)
	}
	if parsedURL.Scheme != "https" && !(uCfg.AllowLoopback && parsedURL.Scheme == "http") {
		return "", fmt.Errorf("oauth token_url must use https:// (got %q)", parsedURL.Scheme)
	}

	cacheKey := fmt.Sprintf("%s\x00%s\x00%s", upstream, oc.Resource, strings.Join(oc.Scopes, " "))
	now := m.now()

	m.mu.Lock()
	if cached, ok := m.cache[cacheKey]; ok && now.Add(10*time.Second).Before(cached.expiresAt) {
		m.mu.Unlock()
		return cached.accessToken, nil
	}
	vault := m.vault
	m.mu.Unlock()

	clientSecret := oc.ClientSecret
	subjectToken := oc.SubjectToken
	if vault != nil {
		if clientSecret != "" {
			if clientSecret, err = vault.ResolveValue(clientSecret); err != nil {
				return "", err
			}
		}
		if subjectToken != "" {
			if subjectToken, err = vault.ResolveValue(subjectToken); err != nil {
				return "", err
			}
		}
	}

	form := url.Values{}
	grant := strings.ToLower(strings.TrimSpace(oc.GrantType))
	if grant == "" {
		grant = "client_credentials"
	}
	switch grant {
	case "client_credentials":
		form.Set("grant_type", "client_credentials")
	case "token_exchange":
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
		if subjectToken == "" {
			return "", errors.New("oauth token_exchange requires subject_token")
		}
		form.Set("subject_token", subjectToken)
		form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
	default:
		return "", fmt.Errorf("unsupported oauth grant_type %q", oc.GrantType)
	}

	if oc.ClientID != "" {
		form.Set("client_id", oc.ClientID)
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	if oc.Resource != "" {
		form.Set("resource", oc.Resource) // RFC 8707 audience indicator
	}
	if len(oc.Scopes) > 0 {
		form.Set("scope", strings.Join(oc.Scopes, " "))
	}

	tlsCfg, err := transport.BuildTLSConfig(uCfg.TLS)
	if err != nil {
		return "", err
	}
	dialer := transport.NewSafeDialer(uCfg.AllowLoopback)
	httpTr := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: tlsCfg,
	}
	defer httpTr.CloseIdleConnections()
	httpClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: httpTr,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, oc.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("oauth token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("oauth token endpoint HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.AccessToken == "" {
		return "", fmt.Errorf("invalid oauth token response")
	}

	ttl := maxCachedTokenTTL
	if tokenResp.ExpiresIn > 0 {
		exp := time.Duration(tokenResp.ExpiresIn) * time.Second
		if exp < ttl {
			ttl = exp
		}
	}

	m.mu.Lock()
	m.cache[cacheKey] = cachedToken{
		accessToken: tokenResp.AccessToken,
		tokenType:   tokenResp.TokenType,
		expiresAt:   m.now().Add(ttl),
	}
	m.mu.Unlock()

	return tokenResp.AccessToken, nil
}
