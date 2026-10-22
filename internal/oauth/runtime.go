package oauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/oauth2"
)

// RuntimeOptions configures the non-interactive OAuth handler used by serve.
type RuntimeOptions struct {
	Store        *Store
	Server       string
	Resource     string
	ClientID     string
	ClientSecret credential.Secret
	Scopes       []string
	HTTPClient   *http.Client
	Logger       *slog.Logger
}

// RuntimeHandler implements auth.OAuthHandler for a running proxy. It never
// prompts: when a request is rejected and the stored token cannot be used, it
// returns ErrReauthRequired so the supervisor can degrade the upstream and the
// operator can run "outpost auth login".
type RuntimeHandler struct {
	source oauth2.TokenSource
	reason string
	server string
}

var _ auth.OAuthHandler = (*RuntimeHandler)(nil)

// NewRuntimeHandler loads a stored token and prepares its refresh source. It
// returns a handler even when the token is missing or unusable; the handler
// then reports a safe reauthorization hint instead of failing Outpost startup.
func NewRuntimeHandler(opts RuntimeOptions) *RuntimeHandler {
	h := &RuntimeHandler{server: opts.Server}
	if opts.Store == nil {
		h.reason = "no OAuth token store configured"
		return h
	}
	tf, err := opts.Store.Load()
	if err != nil {
		if errors.Is(err, ErrNotLoggedIn) {
			h.reason = fmt.Sprintf("no stored token for %s; run outpost auth login %s", opts.Server, opts.Server)
		} else {
			h.reason = fmt.Sprintf("stored token for %s is unavailable; run outpost auth login %s", opts.Server, opts.Server)
			logSafe(opts.Logger, "stored OAuth token is unusable", opts.Server, err)
		}
		return h
	}
	if opts.Resource == "" || tf.Resource != opts.Resource {
		h.reason = fmt.Sprintf("stored token does not match the configured resource for %s; run outpost auth login %s", opts.Server, opts.Server)
		return h
	}
	if opts.ClientID != "" && tf.Client.ClientID != opts.ClientID {
		h.reason = fmt.Sprintf("stored token was issued to a different OAuth client for %s; run outpost auth login %s", opts.Server, opts.Server)
		return h
	}
	clientID := tf.Client.ClientID
	if opts.ClientID != "" {
		clientID = opts.ClientID
	}
	if clientID == "" || tf.Client.TokenURL == "" {
		h.reason = fmt.Sprintf("stored token has incomplete OAuth client state for %s; run outpost auth login %s", opts.Server, opts.Server)
		return h
	}
	if !tf.Token.Valid() && tf.Token.RefreshToken == "" {
		h.reason = fmt.Sprintf("stored token for %s has expired; run outpost auth login %s", opts.Server, opts.Server)
		return h
	}

	clientSecret := tf.Client.ClientSecret
	if !opts.ClientSecret.Empty() {
		clientSecret = opts.ClientSecret.Reveal()
		// The configured secret is resolved from its external source for every
		// refresh; do not persist it into the token file.
		opts.Store.omitClientSecret = true
	}
	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = tf.Client.Scopes
	}
	cfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   tf.Client.AuthURL,
			TokenURL:  tf.Client.TokenURL,
			AuthStyle: tf.Client.AuthStyle,
		},
		RedirectURL: tf.Client.RedirectURL,
		Scopes:      append([]string(nil), scopes...),
	}
	// The token source outlives the connection attempt: oauth2 stores this
	// context for future refreshes. Never bind it to the connect request.
	refreshCtx := context.Background()
	if opts.HTTPClient != nil {
		refreshCtx = context.WithValue(refreshCtx, oauth2.HTTPClient, opts.HTTPClient)
	}
	h.source = newSavingTokenSource(
		cfg.TokenSource(refreshCtx, &tf.Token),
		opts.Store,
		cfg,
		&tf.Token,
		opts.Logger,
	)
	return h
}

// TokenSource implements auth.OAuthHandler.
func (h *RuntimeHandler) TokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return h.source, nil
}

// Authorize implements auth.OAuthHandler. It consumes the rejected response and
// asks the operator to log in; serve never opens a browser or prompts.
func (h *RuntimeHandler) Authorize(ctx context.Context, req *http.Request, resp *http.Response) error {
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	if h.reason != "" {
		return fmt.Errorf("%w: %s", ErrReauthRequired, h.reason)
	}
	return fmt.Errorf("%w: run outpost auth login %s", ErrReauthRequired, h.server)
}

// AuthRequired reports whether the handler has a known authorization problem.
func (h *RuntimeHandler) AuthRequired() bool { return h.reason != "" }

// Reason returns a safe diagnostic hint, never a token or secret.
func (h *RuntimeHandler) Reason() string { return h.reason }

// savingTokenSource persists rotated tokens. A save failure is logged but does
// not discard the usable in-memory token.
type savingTokenSource struct {
	mu     sync.Mutex
	src    oauth2.TokenSource
	store  *Store
	cfg    *oauth2.Config
	last   string
	log    *slog.Logger
	server string
}

func newSavingTokenSource(src oauth2.TokenSource, store *Store, cfg *oauth2.Config, initial *oauth2.Token, log *slog.Logger) oauth2.TokenSource {
	if src == nil {
		return nil
	}
	s := &savingTokenSource{src: src, store: store, cfg: cfg, log: log}
	if initial != nil {
		s.last = tokenSignature(initial)
	}
	return s
}

func (s *savingTokenSource) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, err := s.src.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, fmt.Errorf("OAuth token source returned nil token")
	}
	sig := tokenSignature(tok)
	if sig == s.last {
		return tok, nil
	}
	s.last = sig
	if err := s.store.saveFromConfig(s.cfg, tok); err != nil {
		logSafe(s.log, "could not persist refreshed OAuth token", s.store.server, err)
	}
	return tok, nil
}

func tokenSignature(tok *oauth2.Token) string {
	if tok == nil {
		return ""
	}
	return tok.AccessToken + "\x00" + tok.RefreshToken + "\x00" + tok.TokenType + "\x00" + tok.Expiry.UTC().Format(time.RFC3339Nano)
}

// logSafe logs an OAuth error without ever including a token or secret.
func logSafe(log *slog.Logger, msg, server string, err error) {
	if log == nil {
		return
	}
	log.Warn(msg, "server", server, "error", err)
}
