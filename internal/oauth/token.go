// Package oauth implements Outpost's ownership of upstream OAuth credentials:
// the per-server token file, the non-interactive runtime handler used by
// "serve", and the interactive login helper used by "outpost auth login".
package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"golang.org/x/oauth2"
)

const (
	tokenFileVersion = 1
	maxTokenFileSize = 4 << 20 // 4 MiB
)

var (
	// ErrNotLoggedIn means no token file exists for a server.
	ErrNotLoggedIn = errors.New("no stored OAuth token")
	// ErrReauthRequired is returned to the MCP transport when a request is
	// rejected and Outpost cannot refresh the token without user interaction.
	ErrReauthRequired = errors.New("upstream authorization required")
)

// ClientConfig is the OAuth client and endpoint state needed to refresh a
// token. It is stored alongside the token because discovery and dynamic client
// registration are not repeated during normal operation.
type ClientConfig struct {
	ClientID     string           `json:"client_id"`
	ClientSecret string           `json:"client_secret,omitempty"`
	AuthURL      string           `json:"auth_url,omitempty"`
	TokenURL     string           `json:"token_url"`
	AuthStyle    oauth2.AuthStyle `json:"auth_style,omitempty"`
	RedirectURL  string           `json:"redirect_url,omitempty"`
	Scopes       []string         `json:"scopes,omitempty"`
}

// TokenFile is the versioned JSON document stored per OAuth server. It is
// written with mode 0600 and is not encrypted; file permissions and host
// security are the boundary.
type TokenFile struct {
	Version   int          `json:"version"`
	Server    string       `json:"server"`
	Resource  string       `json:"resource"`
	Client    ClientConfig `json:"client"`
	Token     oauth2.Token `json:"token"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// Status is safe to print: it contains no access or refresh token values.
type Status struct {
	Path            string
	Server          string
	Resource        string
	ClientID        string
	ExpiresAt       time.Time
	Expired         bool
	HasRefreshToken bool
	UpdatedAt       time.Time
}

// Store manages one server's token file.
type Store struct {
	path     string
	server   string
	resource string
	// omitClientSecret prevents a configured OAuth client secret from being
	// copied into the token file. Configured secrets are resolved from their
	// external source for every refresh instead. A secret issued by dynamic
	// client registration has no external source and is persisted.
	omitClientSecret bool
}

// NewStore returns a token store for path. Server and resource are written into
// new token files and checked when loading an existing one.
func NewStore(path, server, resource string) *Store {
	return &Store{path: path, server: server, resource: resource}
}

// Path returns the token file path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load reads and validates the token file.
func (s *Store) Load() (*TokenFile, error) {
	if s == nil || s.path == "" {
		return nil, ErrNotLoggedIn
	}
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotLoggedIn
		}
		return nil, fmt.Errorf("reading OAuth token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("OAuth token path %s is not a regular file", s.path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("OAuth token file %s must not be accessible by group or others (chmod 600)", s.path)
	}
	if info.Size() > maxTokenFileSize {
		return nil, fmt.Errorf("OAuth token file %s is too large", s.path)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("reading OAuth token file: %w", err)
	}
	var tf TokenFile
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&tf); err != nil {
		return nil, fmt.Errorf("parsing OAuth token file %s: %w", s.path, err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("parsing OAuth token file %s: %w", s.path, err)
	}
	if tf.Version != tokenFileVersion {
		return nil, fmt.Errorf("OAuth token file %s has unsupported version %d", s.path, tf.Version)
	}
	if tf.Server != "" && s.server != "" && tf.Server != s.server {
		return nil, fmt.Errorf("OAuth token file %s belongs to server %q, not %q", s.path, tf.Server, s.server)
	}
	if tf.Resource == "" {
		return nil, fmt.Errorf("OAuth token file %s has no resource URL", s.path)
	}
	if tf.Token.AccessToken == "" {
		return nil, fmt.Errorf("OAuth token file %s has no access token", s.path)
	}
	return &tf, nil
}

// Save writes tf atomically with mode 0600. The parent directory is created
// with mode 0700 and must not be group- or world-writable.
func (s *Store) Save(tf *TokenFile) error {
	if s == nil || s.path == "" {
		return fmt.Errorf("OAuth token path is empty")
	}
	if tf == nil {
		return fmt.Errorf("OAuth token is nil")
	}
	if tf.Server == "" {
		tf.Server = s.server
	}
	if tf.Resource == "" {
		tf.Resource = s.resource
	}
	if tf.Client.TokenURL == "" {
		return fmt.Errorf("OAuth token has no token endpoint")
	}
	if tf.Token.AccessToken == "" {
		return fmt.Errorf("OAuth token has no access token")
	}
	tf.Version = tokenFileVersion
	tf.UpdatedAt = time.Now().UTC()

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating OAuth token directory: %w", err)
	}
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("OAuth token parent %s is not a directory", dir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("OAuth token directory %s must not be group- or world-writable", dir)
		}
	}
	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding OAuth token: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".oauth-token-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary OAuth token file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("setting OAuth token permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("writing OAuth token: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("syncing OAuth token: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing OAuth token: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replacing OAuth token file: %w", err)
	}
	return nil
}

// LoadStatus returns metadata about the stored token without exposing token
// values.
func (s *Store) LoadStatus() (*Status, error) {
	tf, err := s.Load()
	if err != nil {
		return nil, err
	}
	return &Status{
		Path:            s.path,
		Server:          tf.Server,
		Resource:        tf.Resource,
		ClientID:        tf.Client.ClientID,
		ExpiresAt:       tf.Token.Expiry,
		Expired:         !tf.Token.Valid(),
		HasRefreshToken: tf.Token.RefreshToken != "",
		UpdatedAt:       tf.UpdatedAt,
	}, nil
}

// Remove deletes the token file.
func (s *Store) Remove() error {
	if s == nil || s.path == "" {
		return ErrNotLoggedIn
	}
	if err := os.Remove(s.path); err != nil {
		if os.IsNotExist(err) {
			return ErrNotLoggedIn
		}
		return fmt.Errorf("removing OAuth token file: %w", err)
	}
	return nil
}

// saveFromConfig persists a token obtained by the SDK's authorization handler.
func (s *Store) saveFromConfig(cfg *oauth2.Config, token *oauth2.Token) error {
	if cfg == nil || token == nil {
		return fmt.Errorf("missing OAuth client or token")
	}
	clientSecret := cfg.ClientSecret
	if s.omitClientSecret {
		clientSecret = ""
	}
	return s.Save(&TokenFile{
		Server:   s.server,
		Resource: s.resource,
		Client: ClientConfig{
			ClientID:     cfg.ClientID,
			ClientSecret: clientSecret,
			AuthURL:      cfg.Endpoint.AuthURL,
			TokenURL:     cfg.Endpoint.TokenURL,
			AuthStyle:    cfg.Endpoint.AuthStyle,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       append([]string(nil), cfg.Scopes...),
		},
		Token: *token,
	})
}

// ensureEOF rejects trailing JSON values so a corrupt or concatenated token
// file cannot be partially accepted.
func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return fmt.Errorf("multiple JSON values are not supported")
}
