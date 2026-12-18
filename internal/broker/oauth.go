package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/transport"
)

// =============================================================================
// Constants & types
// =============================================================================

// OAuth broker cache limits, request timeouts, and bounded response caps.
const (
	maxCachedTokenTTL     = 5 * time.Minute
	maxCachedTokenSeconds = int64(maxCachedTokenTTL / time.Second)
	tokenRefreshSkew      = 10 * time.Second
	tokenRequestTimeout   = 10 * time.Second
	maxTokenResponseBytes = 256 * 1024
	maxErrorSnippetBytes  = 512
	maxCacheEntries       = 256
)

// cachedToken stores a cached bearer access token and its expiration timestamp.
type cachedToken struct {
	accessToken string
	expiresAt   time.Time
}

// Manager mints and caches short-lived, RFC 8707 audience-bound OAuth 2.1
// tokens for remote MCP upstreams without ever forwarding inbound client
// tokens.
//
// Constructed by `internal/daemon` via [NewManager], wired into HTTP
// upstreams via [Manager.HeaderProvider], and safe for concurrent use as well
// as nil-receiver and zero-value calls.
type Manager struct {
	vault *secrets.Vault
	now   func() time.Time

	mu       sync.Mutex
	vaultGen uint64
	cache    map[string]cachedToken
}

// =============================================================================
// Construction & configuration
// =============================================================================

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

// SetVault replaces the active [secrets.Vault], advances the internal vault
// generation, and flushes all cached access tokens so subsequent requests
// re-resolve credentials and in-flight pre-reload fetches cannot repopulate
// the cache.
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or
// `POST /v1/reload`.
func (m *Manager) SetVault(v *secrets.Vault) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.vault = v
	m.vaultGen++
	m.cache = make(map[string]cachedToken)
	m.mu.Unlock()
}

// HeaderProvider returns a [transport.HeaderProvider] closure that injects a
// freshly minted or cached `Authorization: Bearer <token>` header for an
// OAuth-configured upstream, or `nil` when m is nil or OAuth is not configured.
//
// It snapshots `uCfg.OAuth` and its `Scopes` slice so later caller mutations
// cannot race with the returned provider. Called by `internal/daemon` inside
// its `TransportFactory` and registered on [transport.StreamableHTTPTransport]
// via `SetHeaderProvider`.
func (m *Manager) HeaderProvider(
	upstream string,
	uCfg config.UpstreamConfig,
) transport.HeaderProvider {
	if m == nil || uCfg.OAuth == nil || strings.TrimSpace(uCfg.OAuth.TokenURL) == "" {
		return nil
	}
	ocCopy := *uCfg.OAuth
	ocCopy.Scopes = slices.Clone(uCfg.OAuth.Scopes)
	uCfg.OAuth = &ocCopy

	return func(ctx context.Context) (map[string]string, error) {
		tok, err := m.GetToken(ctx, upstream, uCfg)
		if err != nil {
			return nil, err
		}
		return map[string]string{"Authorization": "Bearer " + tok}, nil
	}
}

// =============================================================================
// Token acquisition
// =============================================================================

// GetToken returns a cached OAuth 2.1 access token for upstream when valid
// (more than 10 seconds remaining before expiry) or mints a new token from
// `uCfg.OAuth.TokenURL`.
//
// Called by [Manager.HeaderProvider] on outbound
// `StreamableHTTPTransport.Send` calls and directly in tests. Resolves
// `secret://` references via [secrets.Vault] (failing closed with a nil
// vault), enforces `https://` (allowing `http://` only for loopback hosts
// when `uCfg.AllowLoopback` is set), disables HTTP redirects, dials via
// [transport.NewSafeDialer] and [transport.BuildTLSConfig], validates Bearer
// `token_type` and clean `access_token` values, caps cached TTL at 5 minutes,
// and runs HTTP calls outside `m.mu`.
func (m *Manager) GetToken(
	ctx context.Context,
	upstream string,
	uCfg config.UpstreamConfig,
) (string, error) {
	if m == nil {
		return "", errors.New("oauth broker manager is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if uCfg.OAuth == nil || strings.TrimSpace(uCfg.OAuth.TokenURL) == "" {
		return "", errors.New("oauth config missing token_url")
	}

	oc := uCfg.OAuth
	parsedURL, err := url.Parse(oc.TokenURL)
	if err != nil {
		return "", fmt.Errorf("parse oauth token_url: %w", err)
	}
	if parsedURL.Host == "" {
		return "", errors.New("oauth token_url missing host")
	}
	switch parsedURL.Scheme {
	case "https":
	case "http":
		if !uCfg.AllowLoopback {
			return "", fmt.Errorf("oauth token_url must use https:// (got %q)", parsedURL.Scheme)
		}
		if !isLoopbackHost(parsedURL.Hostname()) {
			return "", fmt.Errorf(
				"oauth http:// token_url %q is only allowed for loopback hosts",
				parsedURL.Host,
			)
		}
	default:
		return "", fmt.Errorf("oauth token_url must use https:// (got %q)", parsedURL.Scheme)
	}

	grant := strings.ToLower(strings.TrimSpace(oc.GrantType))
	if grant == "" {
		grant = "client_credentials"
	}
	if grant != "client_credentials" && grant != "token_exchange" {
		return "", fmt.Errorf("unsupported oauth grant_type %q", oc.GrantType)
	}

	cacheKey := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		upstream, oc.TokenURL, grant, oc.ClientID, oc.Resource, strings.Join(oc.Scopes, " "))

	nowFn := m.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	m.mu.Lock()
	if m.cache != nil {
		cached, ok := m.cache[cacheKey]
		if ok && now.Add(tokenRefreshSkew).Before(cached.expiresAt) {
			m.mu.Unlock()
			return cached.accessToken, nil
		}
	}
	vault := m.vault
	gen := m.vaultGen
	m.mu.Unlock()

	clientSecret, err := resolveOAuthSecret(vault, oc.ClientSecret)
	if err != nil {
		return "", err
	}
	subjectToken, err := resolveOAuthSecret(vault, oc.SubjectToken)
	if err != nil {
		return "", err
	}

	form := url.Values{}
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
		Timeout:   tokenRequestTimeout,
		Transport: httpTr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("oauth token endpoint redirects are disallowed")
		},
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		oc.TokenURL,
		strings.NewReader(form.Encode()),
	)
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > maxErrorSnippetBytes {
			snippet = snippet[:maxErrorSnippetBytes] + "..."
		}
		return "", fmt.Errorf("oauth token endpoint HTTP %d: %s", resp.StatusCode, snippet)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", errors.New("invalid oauth token response")
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" ||
		strings.ContainsAny(tokenResp.AccessToken, "\r\n\x00") {
		return "", errors.New("invalid oauth token response")
	}
	if tt := strings.TrimSpace(tokenResp.TokenType); tt != "" && !strings.EqualFold(tt, "bearer") {
		return "", fmt.Errorf("unsupported oauth token_type %q", tokenResp.TokenType)
	}

	ttl := maxCachedTokenTTL
	if tokenResp.ExpiresIn > 0 && tokenResp.ExpiresIn < maxCachedTokenSeconds {
		ttl = time.Duration(tokenResp.ExpiresIn) * time.Second
	}

	if ttl > tokenRefreshSkew {
		storeNow := nowFn()
		m.mu.Lock()
		if m.vaultGen == gen {
			if m.cache == nil {
				m.cache = make(map[string]cachedToken)
			}
			for k, ct := range m.cache {
				if !storeNow.Add(tokenRefreshSkew).Before(ct.expiresAt) {
					delete(m.cache, k)
				}
			}
			if len(m.cache) >= maxCacheEntries {
				var (
					victimKey string
					victimExp time.Time
				)
				for k, ct := range m.cache {
					if victimKey == "" ||
						ct.expiresAt.Before(victimExp) ||
						(ct.expiresAt.Equal(victimExp) && k < victimKey) {
						victimKey = k
						victimExp = ct.expiresAt
					}
				}
				if victimKey != "" {
					delete(m.cache, victimKey)
				}
			}
			m.cache[cacheKey] = cachedToken{
				accessToken: tokenResp.AccessToken,
				expiresAt:   storeNow.Add(ttl),
			}
		}
		m.mu.Unlock()
	}

	return tokenResp.AccessToken, nil
}

// =============================================================================
// Helpers
// =============================================================================

// resolveOAuthSecret resolves raw via vault, failing closed when a secret://
// reference is supplied without an initialized vault.
func resolveOAuthSecret(vault *secrets.Vault, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if vault == nil {
		if strings.Contains(raw, secrets.SecretPrefix) {
			return "", errors.New("oauth secret reference requires an initialized vault")
		}
		return raw, nil
	}
	return vault.ResolveValue(raw)
}

// isLoopbackHost reports whether host names localhost, a *.localhost
// subdomain, or a loopback IPv4/IPv6 address (including IPv4-mapped and zoned).
func isLoopbackHost(host string) bool {
	low := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(low); err == nil {
		return ip.WithZone("").Unmap().IsLoopback()
	}
	return false
}
