package upstream

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/ADPer0705/outpost/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// OAuthLoginOptions controls the interactive login command. It is never used by
// serve.
type OAuthLoginOptions struct {
	Output      io.Writer
	OpenBrowser bool
	Timeout     time.Duration
}

// LoginOAuth performs the authorization-code flow for one configured server and
// persists the resulting token. It deliberately does not start the security
// detector or the full server.
func LoginOAuth(ctx context.Context, cfg *config.Config, cfgPath, serverName string, opts OAuthLoginOptions) error {
	if cfg == nil {
		return fmt.Errorf("config must not be nil")
	}
	cfg = cfg.Expanded()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	if err := cfg.ValidateOAuthTokenPaths(cfgPath); err != nil {
		return err
	}
	s, ok := cfg.Servers[serverName]
	if !ok || s == nil {
		return fmt.Errorf("unknown server %q", serverName)
	}
	if s.Transport != config.TransportHTTP {
		return fmt.Errorf("server %q uses the %s transport, not http", serverName, s.Transport)
	}
	if s.Auth.Type != config.AuthTypeOAuth {
		return fmt.Errorf("server %q does not use OAuth auth", serverName)
	}
	creds, err := resolver.New(cfg, cfgPath)
	if err != nil {
		return err
	}
	values, err := creds.Resolve(ctx, serverName)
	if err != nil {
		return err
	}
	path, err := config.OAuthTokenPath(cfgPath, s.Auth, serverName)
	if err != nil {
		return err
	}
	store := oauth.NewStore(path, serverName, s.URL)
	out := opts.Output
	if out == nil {
		out = os.Stdout
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	if timeout < 0 {
		return fmt.Errorf("login timeout must not be negative")
	}

	var session *oauth.LoginSession
	session, err = oauth.NewLoginSession(ctx, oauth.LoginOptions{
		Store:        store,
		Server:       serverName,
		Resource:     s.URL,
		ClientID:     s.Auth.ClientID,
		ClientSecret: values.OAuthClientSecret,
		Scopes:       s.Auth.Scopes,
		RedirectURL:  s.Auth.RedirectURL,
		OpenBrowser:  opts.OpenBrowser,
		Timeout:      timeout,
		OnAuthorizationURL: func(rawURL string) {
			fmt.Fprintf(out, "Authorize Outpost for server %q by opening:\n\n  %s\n\n", serverName, rawURL)
			fmt.Fprintln(out, "Waiting for the loopback callback. Press Ctrl-C to cancel.")
			if redirect := session.RedirectURL(); redirect != "" {
				if u, parseErr := url.Parse(redirect); parseErr == nil && u.Port() != "" {
					fmt.Fprintf(out, "Headless hint: forward 127.0.0.1:%s over SSH, or copy the resulting token file from a browser-capable machine.\n", u.Port())
				}
			}
			fmt.Fprintln(out)
		},
	})
	if err != nil {
		return fmt.Errorf("starting OAuth login for %q: %w", serverName, err)
	}
	defer session.Close()

	headers := values.Headers
	base := http.DefaultTransport
	if len(headers) > 0 {
		base = &headerTransport{base: base, headers: headers}
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint:     s.URL,
		HTTPClient:   &http.Client{Transport: base},
		OAuthHandler: session.Handler(),
	}
	loginCtx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "outpost", Version: version.Version}, nil)
	sess, err := client.Connect(loginCtx, transport, nil)
	if err != nil {
		if session.Saved() {
			return fmt.Errorf("authorization completed and the token was saved, but the MCP handshake failed: %w", err)
		}
		return fmt.Errorf("OAuth login for %q: %w", serverName, err)
	}
	defer sess.Close()
	if !session.Saved() {
		return fmt.Errorf("server %q did not request authorization; no token was saved", serverName)
	}
	status, err := store.LoadStatus()
	if err != nil {
		return fmt.Errorf("token was saved but could not be verified: %w", err)
	}
	fmt.Fprintf(out, "logged in to %q\n", serverName)
	fmt.Fprintf(out, "token file: %s\n", status.Path)
	if !status.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "expires: %s\n", status.ExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Fprintln(out, "expires: never (according to the authorization server)")
	}
	if status.HasRefreshToken {
		fmt.Fprintln(out, "refresh token: stored")
	}
	return nil
}
