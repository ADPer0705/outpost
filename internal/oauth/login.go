package oauth

import (
	"context"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

const defaultLoginTimeout = 5 * time.Minute

// LoginOptions configures an interactive authorization-code login.
type LoginOptions struct {
	Store        *Store
	Server       string
	Resource     string
	ClientID     string
	ClientSecret credential.Secret
	Scopes       []string
	RedirectURL  string
	OpenBrowser  bool
	// OnAuthorizationURL receives the URL to open. It is always called, even
	// when OpenBrowser is true, so a headless operator can copy it.
	OnAuthorizationURL func(string)
	Timeout            time.Duration
	HTTPClient         *http.Client
	Logger             *slog.Logger
}

// LoginSession owns the loopback callback listener and the SDK authorization
// handler for one login. Close it when the connection attempt finishes.
type LoginSession struct {
	opts      LoginOptions
	ctx       context.Context
	cancel    context.CancelFunc
	handler   *auth.AuthorizationCodeHandler
	redirect  string
	listener  net.Listener
	server    *http.Server
	results   chan callbackResult
	close     sync.Once
	saved     atomic.Bool
	delivered atomic.Bool
}

type callbackResult struct {
	code  string
	state string
	iss   string
	err   error
}

// NewLoginSession starts a loopback callback listener and configures the MCP
// SDK's authorization-code flow. It does not open a browser until the upstream
// actually challenges a request.
func NewLoginSession(parent context.Context, opts LoginOptions) (_ *LoginSession, err error) {
	if opts.Store == nil || opts.Store.Path() == "" {
		return nil, fmt.Errorf("OAuth token store is required")
	}
	if opts.Server == "" || opts.Resource == "" {
		return nil, fmt.Errorf("server and resource are required for OAuth login")
	}
	if opts.ClientSecret != "" && opts.ClientID == "" {
		return nil, fmt.Errorf("a client secret requires a client ID")
	}
	// A pre-registered client secret comes from an external credential source.
	// Resolve it again on refresh instead of copying it into the token file.
	// Dynamic registration secrets have no external source, so they are kept.
	if !opts.ClientSecret.Empty() {
		opts.Store.omitClientSecret = true
	}
	if parent == nil {
		parent = context.Background()
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = defaultLoginTimeout
	}
	if timeout < 0 {
		return nil, fmt.Errorf("login timeout must not be negative")
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	s := &LoginSession{
		opts:    opts,
		ctx:     ctx,
		cancel:  cancel,
		results: make(chan callbackResult, 1),
	}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()

	redirect, listener, err := startCallbackListener(ctx, opts.RedirectURL)
	if err != nil {
		return nil, err
	}
	s.redirect = redirect
	s.listener = listener
	parsed, err := url.Parse(redirect)
	if err != nil {
		return nil, fmt.Errorf("parsing redirect URL: %w", err)
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	mux := http.NewServeMux()
	mux.HandleFunc(path, s.handleCallback)
	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
	}
	go func() {
		if err := s.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			// The callback listener is best-effort; the fetcher also observes
			// context cancellation, so do not log the authorization URL.
			select {
			case s.results <- callbackResult{err: fmt.Errorf("callback listener failed")}:
			default:
			}
		}
	}()

	cfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              redirect,
		RequestRefreshToken:      true,
		Client:                   opts.HTTPClient,
		AuthorizationCodeFetcher: s.fetchAuthorizationCode,
		NewTokenSource: func(ctx context.Context, cfg *oauth2.Config, token *oauth2.Token) (oauth2.TokenSource, error) {
			if err := opts.Store.saveFromConfig(cfg, token); err != nil {
				return nil, fmt.Errorf("persisting OAuth token: %w", err)
			}
			s.saved.Store(true)
			return newSavingTokenSource(cfg.TokenSource(ctx, token), opts.Store, cfg, token, opts.Logger), nil
		},
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	if len(opts.Scopes) > 0 {
		cfg.ScopeFilter = func([]string) []string {
			return append([]string(nil), opts.Scopes...)
		}
	}
	if opts.ClientID != "" {
		client := &oauthex.ClientCredentials{ClientID: opts.ClientID}
		if !opts.ClientSecret.Empty() {
			client.ClientSecretAuth = &oauthex.ClientSecretAuth{ClientSecret: opts.ClientSecret.Reveal()}
		}
		cfg.PreregisteredClient = client
	} else {
		metadata := &oauthex.ClientRegistrationMetadata{
			RedirectURIs:            []string{redirect},
			TokenEndpointAuthMethod: "none",
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			ClientName:              "Outpost",
			ApplicationType:         "native",
		}
		if len(opts.Scopes) > 0 {
			metadata.Scope = strings.Join(opts.Scopes, " ")
		}
		cfg.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{Metadata: metadata}
	}
	handler, err := auth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		return nil, fmt.Errorf("configuring OAuth login: %w", err)
	}
	s.handler = handler
	return s, nil
}

// Handler returns the SDK OAuth handler to attach to a Streamable HTTP
// transport.
func (s *LoginSession) Handler() *auth.AuthorizationCodeHandler {
	if s == nil {
		return nil
	}
	return s.handler
}

// RedirectURL returns the loopback redirect URL registered with the
// authorization server.
func (s *LoginSession) RedirectURL() string {
	if s == nil {
		return ""
	}
	return s.redirect
}

// Saved reports whether a token was persisted during this session.
func (s *LoginSession) Saved() bool {
	return s != nil && s.saved.Load()
}

// Close stops the callback listener and releases the login context.
func (s *LoginSession) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.close.Do(func() {
		s.cancel()
		if s.server != nil {
			err = s.server.Close()
		} else if s.listener != nil {
			err = s.listener.Close()
		}
	})
	return err
}

func (s *LoginSession) fetchAuthorizationCode(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
	if args == nil || args.URL == "" {
		return nil, fmt.Errorf("authorization server returned an empty authorization URL")
	}
	s.delivered.Store(false)
	if s.opts.OnAuthorizationURL != nil {
		s.opts.OnAuthorizationURL(args.URL)
	}
	if s.opts.OpenBrowser {
		_ = openBrowser(args.URL)
	}
	select {
	case <-s.ctx.Done():
		return nil, fmt.Errorf("OAuth login timed out or was cancelled")
	case <-ctx.Done():
		return nil, fmt.Errorf("OAuth login was cancelled")
	case result := <-s.results:
		if result.err != nil {
			return nil, result.err
		}
		return &auth.AuthorizationResult{Code: result.code, State: result.state, Iss: result.iss}, nil
	}
}

func (s *LoginSession) handleCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	query := r.URL.Query()
	if errCode := query.Get("error"); errCode != "" {
		description := query.Get("error_description")
		if len(description) > 300 {
			description = description[:300]
		}
		s.deliver(callbackResult{err: fmt.Errorf("authorization failed: %s", sanitizeOAuthError(errCode, description))})
		writeCallbackPage(w, http.StatusBadRequest, false)
		return
	}
	code := query.Get("code")
	state := query.Get("state")
	if code == "" || state == "" {
		s.deliver(callbackResult{err: fmt.Errorf("authorization response is missing code or state")})
		writeCallbackPage(w, http.StatusBadRequest, false)
		return
	}
	if !s.deliver(callbackResult{code: code, state: state, iss: query.Get("iss")}) {
		writeCallbackPage(w, http.StatusTooManyRequests, false)
		return
	}
	writeCallbackPage(w, http.StatusOK, true)
}

func (s *LoginSession) deliver(result callbackResult) bool {
	if !s.delivered.CompareAndSwap(false, true) {
		return false
	}
	select {
	case s.results <- result:
		return true
	case <-s.ctx.Done():
		return false
	default:
		return false
	}
}

func writeCallbackPage(w http.ResponseWriter, status int, ok bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	message := "Authorization received. You can close this window and return to Outpost."
	if !ok {
		message = "Authorization failed. Return to Outpost for details."
	}
	_, _ = io.WriteString(w, "<!doctype html><html><head><title>Outpost</title></head><body><p>"+
		html.EscapeString(message)+"</p></body></html>")
}

// startCallbackListener binds a loopback-only listener and returns the actual
// redirect URL (with the ephemeral port filled in).
func startCallbackListener(ctx context.Context, raw string) (string, net.Listener, error) {
	if raw == "" {
		raw = "http://127.0.0.1:0/callback"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, fmt.Errorf("parsing redirect URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", nil, fmt.Errorf("redirect URL must be a plain loopback http URL")
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", nil, fmt.Errorf("redirect URL host must be loopback")
		}
	}
	listenHost := host
	redirectHost := u.Hostname()
	if host == "localhost" {
		// Bind and advertise IPv4 loopback explicitly. Advertising "localhost"
		// can send a browser to ::1 while the listener is on 127.0.0.1.
		listenHost = "127.0.0.1"
		redirectHost = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		port = "0"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, port))
	if err != nil {
		return "", nil, fmt.Errorf("starting OAuth callback listener on %s: %w", net.JoinHostPort(listenHost, port), err)
	}
	select {
	case <-ctx.Done():
		ln.Close()
		return "", nil, fmt.Errorf("OAuth login was cancelled")
	default:
	}
	actualPort := ""
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		actualPort = strconv.Itoa(addr.Port)
	} else if _, p, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		actualPort = p
	}
	if actualPort == "" {
		ln.Close()
		return "", nil, fmt.Errorf("could not determine OAuth callback port")
	}
	u.Host = net.JoinHostPort(redirectHost, actualPort)
	return u.String(), ln, nil
}

func sanitizeOAuthError(code, description string) string {
	code = strings.TrimSpace(code)
	if len(code) > 100 {
		code = code[:100]
	}
	description = strings.TrimSpace(description)
	if len(description) > 200 {
		description = description[:200]
	}
	description = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, description)
	if description == "" {
		return code
	}
	return code + ": " + description
}
