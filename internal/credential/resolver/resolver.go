// Package resolver turns declarative credential sources into the concrete
// values needed to connect one upstream server. It is deliberately separate
// from internal/config so config validation never reads secrets.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

// Resolver resolves the credentials used by one upstream server. It holds only
// source descriptions, never cached secret values.
type Resolver struct {
	cfg      *config.Config
	cfgPath  string
	sources  map[string]credential.Source
	stripEnv []string
}

// Resolved is the set of runtime values needed to construct a transport for one
// server. Values are wrapped in credential.Secret so accidental printing is
// redacted.
type Resolved struct {
	Env     map[string]string
	Headers map[string]string

	BearerToken credential.Secret

	OAuthClientSecret    credential.Secret
	HasOAuthClientSecret bool
}

// New builds a resolver from an expanded config. cfgPath is used only for
// diagnostics and default OAuth token paths; credential values are not read
// until Resolve is called.
func New(cfg *config.Config, cfgPath string) (*Resolver, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	r := &Resolver{
		cfg:     cfg,
		cfgPath: cfgPath,
		sources: make(map[string]credential.Source, len(cfg.Credentials)),
	}
	for _, name := range cfg.CredentialNames() {
		cred := cfg.Credentials[name]
		if cred == nil {
			return nil, fmt.Errorf("credential %q has an empty definition", name)
		}
		switch cred.Source {
		case config.CredentialSourceEnv:
			if !validEnvName(cred.Name) {
				return nil, fmt.Errorf("credential %q has an invalid environment variable name", name)
			}
			r.sources[name] = credential.EnvSource{Name: cred.Name}
		case config.CredentialSourceFile:
			if strings.Contains(cred.Path, "${") {
				return nil, fmt.Errorf("credential %q file path contains an unresolved reference; use the expanded config", name)
			}
			r.sources[name] = credential.FileSource{Path: cred.Path}
		default:
			return nil, fmt.Errorf("credential %q has unknown source %q", name, cred.Source)
		}
	}
	r.stripEnv = r.collectEnvNames()
	return r, nil
}

// Resolve returns the environment, headers and auth values for one server. It
// reads each referenced source afresh, so rotating a file-backed secret takes
// effect on the next connection attempt.
func (r *Resolver) Resolve(ctx context.Context, server string) (*Resolved, error) {
	s, ok := r.cfg.Servers[server]
	if !ok || s == nil {
		return nil, fmt.Errorf("unknown server %q", server)
	}
	out := &Resolved{}
	switch s.Transport {
	case config.TransportStdio:
		if len(s.Env) > 0 {
			out.Env = make(map[string]string, len(s.Env))
			for key, value := range s.Env {
				resolved, err := r.expand(ctx, value)
				if err != nil {
					return nil, fmt.Errorf("server %q env %s: %w", server, key, err)
				}
				if strings.IndexByte(resolved, 0) >= 0 {
					return nil, fmt.Errorf("server %q env %s contains a NUL byte", server, key)
				}
				out.Env[key] = resolved
			}
		}
	case config.TransportHTTP:
		if len(s.Headers) > 0 {
			out.Headers = make(map[string]string, len(s.Headers))
			for key, value := range s.Headers {
				resolved, err := r.expand(ctx, value)
				if err != nil {
					return nil, fmt.Errorf("server %q header %s: %w", server, key, err)
				}
				if err := validateHeaderValue(resolved); err != nil {
					return nil, fmt.Errorf("server %q header %s: %w", server, key, err)
				}
				out.Headers[key] = resolved
			}
		}
	}
	switch s.Auth.Type {
	case config.AuthTypeBearer:
		ref, ok, err := credential.One(s.Auth.Token)
		if err != nil {
			return nil, fmt.Errorf("server %q auth.token: %w", server, err)
		}
		if !ok {
			return nil, fmt.Errorf("server %q auth.token is not a credential reference", server)
		}
		token, err := r.resolveName(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("server %q auth.token: %w", server, err)
		}
		if err := validateBearerToken(token); err != nil {
			return nil, fmt.Errorf("server %q auth.token: %w", server, err)
		}
		out.BearerToken = token
	case config.AuthTypeOAuth:
		if s.Auth.ClientSecret != "" {
			ref, ok, err := credential.One(s.Auth.ClientSecret)
			if err != nil {
				return nil, fmt.Errorf("server %q auth.client_secret: %w", server, err)
			}
			if !ok {
				return nil, fmt.Errorf("server %q auth.client_secret is not a credential reference", server)
			}
			secret, err := r.resolveName(ctx, ref)
			if err != nil {
				return nil, fmt.Errorf("server %q auth.client_secret: %w", server, err)
			}
			if err := validateOAuthSecret(secret); err != nil {
				return nil, fmt.Errorf("server %q auth.client_secret: %w", server, err)
			}
			out.OAuthClientSecret = secret
			out.HasOAuthClientSecret = true
		}
	}
	return out, nil
}

// Preflight resolves every static credential used by an enabled server. OAuth
// tokens are intentionally not checked here: a missing or expired token marks
// that upstream degraded at connect time rather than preventing Outpost from
// starting.
func (r *Resolver) Preflight(ctx context.Context) error {
	var errs []error
	for _, name := range r.cfg.ServerNames() {
		s := r.cfg.Servers[name]
		if s == nil || !s.Enabled {
			continue
		}
		if _, err := r.Resolve(ctx, name); err != nil {
			errs = append(errs, fmt.Errorf("server %q: %w", name, err))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

// ResolveCredential resolves one declared credential for a CLI diagnostic.
func (r *Resolver) ResolveCredential(ctx context.Context, name string) (credential.Secret, error) {
	return r.resolveName(ctx, name)
}

// CheckCredential reports whether a declared credential can be resolved
// without returning its value.
func (r *Resolver) CheckCredential(ctx context.Context, name string) error {
	_, err := r.resolveName(ctx, name)
	return err
}

// EnvNamesToStrip returns the sorted environment variable names that must be
// removed from every stdio child process. The list contains every declared
// env-backed credential, whether or not a particular server references it, so
// an Outpost-wide secret is never inherited implicitly.
func (r *Resolver) EnvNamesToStrip() []string {
	return append([]string(nil), r.stripEnv...)
}

// ConfigPath returns the config path supplied at construction.
func (r *Resolver) ConfigPath() string { return r.cfgPath }

func (r *Resolver) expand(ctx context.Context, value string) (string, error) {
	return credential.Replace(value, func(name string) (credential.Secret, error) {
		return r.resolveName(ctx, name)
	})
}

func (r *Resolver) resolveName(ctx context.Context, name string) (credential.Secret, error) {
	source, ok := r.sources[name]
	if !ok {
		return "", fmt.Errorf("unknown credential %q", name)
	}
	value, err := source.Resolve(ctx)
	if err != nil {
		return "", err
	}
	if value.Empty() {
		return "", &credential.ErrEmptySecret{Source: source.Describe()}
	}
	return value, nil
}

func (r *Resolver) collectEnvNames() []string {
	seen := map[string]bool{}
	for _, cred := range r.cfg.Credentials {
		if cred == nil || cred.Source != config.CredentialSourceEnv || !validEnvName(cred.Name) {
			continue
		}
		seen[cred.Name] = true
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validateHeaderValue(value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("value must not contain CR or LF")
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("value must not contain a NUL byte")
	}
	return nil
}

func validateBearerToken(token credential.Secret) error {
	if token.Empty() {
		return fmt.Errorf("token is empty")
	}
	for _, r := range token.Reveal() {
		if r <= 0x20 || r >= 0x7f {
			return fmt.Errorf("token must contain printable ASCII without whitespace")
		}
	}
	return nil
}

func validateOAuthSecret(secret credential.Secret) error {
	if secret.Empty() {
		return fmt.Errorf("client secret is empty")
	}
	if strings.ContainsAny(secret.Reveal(), "\x00\r\n") {
		return fmt.Errorf("client secret contains a control character")
	}
	return nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}
