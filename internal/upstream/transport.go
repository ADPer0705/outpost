package upstream

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/ADPer0705/outpost/internal/credential/resolver"
	"github.com/ADPer0705/outpost/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildTransport constructs the MCP transport for an upstream server. Static
// credentials are resolved here, at connection time, so file-backed secrets can
// rotate without rewriting the config. OAuth tokens are handled by a
// non-interactive runtime handler that refreshes them and persists rotations.
func buildTransport(ctx context.Context, name string, s config.Server, creds *resolver.Resolver, cfgPath string, log *slog.Logger) (mcp.Transport, error) {
	var values *resolver.Resolved
	if creds != nil {
		var err error
		values, err = creds.Resolve(ctx, name)
		if err != nil {
			return nil, err
		}
	}
	switch s.Transport {
	case config.TransportStdio:
		if s.Command == "" {
			return nil, fmt.Errorf("stdio transport requires a command")
		}
		cmd := exec.Command(s.Command, s.Args...)
		cmd.Dir = s.Dir
		baseEnv := os.Environ()
		extraEnv := s.Env
		if creds != nil {
			baseEnv = stripEnv(baseEnv, creds.EnvNamesToStrip())
			if values != nil {
				extraEnv = values.Env
			}
		}
		cmd.Env = mergeEnv(baseEnv, extraEnv)
		configureCommand(cmd)
		stderr := newLineWriter(log, name)
		cmd.Stderr = stderr
		return &managedCommandTransport{
			inner:  &mcp.CommandTransport{Command: cmd},
			cmd:    cmd,
			stderr: stderr,
		}, nil
	case config.TransportHTTP:
		if s.URL == "" {
			return nil, fmt.Errorf("http transport requires a url")
		}
		if err := config.ValidateHTTPURL(s.URL); err != nil {
			return nil, err
		}
		endpoint := s.URL
		headers := s.Headers
		if values != nil {
			headers = values.Headers
		}
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid url: %w", err)
		}
		if u.User != nil {
			if s.Auth.Type != "" {
				return nil, fmt.Errorf("url userinfo cannot be combined with auth.type")
			}
			headers = cloneMap(headers)
			if headers == nil {
				headers = map[string]string{}
			}
			if _, exists := headerValue(headers, "Authorization"); exists {
				return nil, fmt.Errorf("url userinfo cannot be combined with an Authorization header")
			}
			username := u.User.Username()
			password, _ := u.User.Password()
			headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
			u.User = nil
			endpoint = u.String()
		}
		if s.Auth.Type == config.AuthTypeBearer {
			if values == nil || values.BearerToken.Empty() {
				return nil, fmt.Errorf("bearer auth requires a resolved credential")
			}
			headers = cloneMap(headers)
			if headers == nil {
				headers = map[string]string{}
			}
			headers["Authorization"] = "Bearer " + values.BearerToken.Reveal()
		}
		base := http.DefaultTransport
		if len(headers) > 0 {
			base = &headerTransport{base: base, headers: headers}
		}
		transport := &mcp.StreamableClientTransport{
			Endpoint:   endpoint,
			HTTPClient: &http.Client{Transport: base},
		}
		if s.Auth.Type == config.AuthTypeOAuth {
			path, err := config.OAuthTokenPath(cfgPath, s.Auth, name)
			if err != nil {
				return nil, err
			}
			var secret credential.Secret
			if values != nil {
				secret = values.OAuthClientSecret
			}
			store := oauth.NewStore(path, name, s.URL)
			transport.OAuthHandler = oauth.NewRuntimeHandler(oauth.RuntimeOptions{
				Store:        store,
				Server:       name,
				Resource:     s.URL,
				ClientID:     s.Auth.ClientID,
				ClientSecret: secret,
				Scopes:       s.Auth.Scopes,
				Logger:       log,
			})
		}
		return transport, nil
	default:
		return nil, fmt.Errorf("unknown transport %q", s.Transport)
	}
}

func cloneMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func headerValue(headers map[string]string, name string) (string, bool) {
	for key, value := range headers {
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

// stripEnv removes named variables from a base environment. Declared
// env-backed credentials must never be inherited implicitly by a stdio child;
// only variables referenced by that server are injected back by mergeEnv.
func stripEnv(base []string, names []string) []string {
	if len(names) == 0 {
		return base
	}
	drop := make(map[string]bool, len(names))
	for _, name := range names {
		drop[envKey(name)] = true
	}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		key := kv
		if i := indexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if drop[envKey(key)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// envKey normalizes environment variable names for the host platform. Windows
// environment variables are case-insensitive, so stripping or overriding
// "TOKEN" must also cover "token"; Unix names are case-sensitive.
func envKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

// managedCommandTransport wraps the SDK command transport so Outpost can flush
// the final stderr line and clean up a process group after the session closes.
type managedCommandTransport struct {
	inner  mcp.Transport
	cmd    *exec.Cmd
	stderr *lineWriter
}

func (t *managedCommandTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.inner.Connect(ctx)
	if err != nil {
		t.flushStderr()
		killProcessGroup(t.cmd)
		return nil, err
	}
	return &managedCommandConnection{Connection: conn, cmd: t.cmd, stderr: t.stderr}, nil
}

type managedCommandConnection struct {
	mcp.Connection
	cmd    *exec.Cmd
	stderr *lineWriter
}

func (c *managedCommandConnection) Close() error {
	err := c.Connection.Close()
	if c.stderr != nil {
		c.stderr.Flush()
	}
	killProcessGroup(c.cmd)
	return err
}

func (t *managedCommandTransport) flushStderr() {
	if t.stderr != nil {
		t.stderr.Flush()
	}
}

// mergeEnv overlays extra on top of base, keeping deterministic order.
func mergeEnv(base []string, extra map[string]string) []string {
	if len(extra) == 0 {
		return base
	}
	env := make(map[string]string, len(base)+len(extra))
	order := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		rawKey := kv
		if i := indexByte(kv, '='); i >= 0 {
			rawKey = kv[:i]
		}
		k := envKey(rawKey)
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = kv
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rawKey := range keys {
		k := envKey(rawKey)
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = rawKey + "=" + extra[rawKey]
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, env[k])
	}
	return out
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// headerTransport injects configured headers (e.g. upstream auth) into every
// request without mutating the caller's request.
type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header, len(t.headers))
	}
	for k, v := range t.headers {
		clone.Header.Set(k, v)
	}
	return t.base.RoundTrip(clone)
}

// lineWriter buffers a child process's stderr and emits one log line per line.
type lineWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	log *slog.Logger
}

func newLineWriter(log *slog.Logger, prefix string) *lineWriter {
	if log == nil {
		return &lineWriter{}
	}
	return &lineWriter{log: log.With("upstream", prefix)}
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	w.buf.Write(p)
	w.flushLocked()
	return n, nil
}

// Flush emits any complete lines plus a final unterminated line. It is called
// when the child exits.
func (w *lineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flushLocked()
	text := string(bytes.TrimRight(w.buf.Bytes(), "\r\n"))
	w.buf.Reset()
	if text != "" && w.log != nil {
		w.log.Debug("upstream stderr", "line", text)
	}
}

func (w *lineWriter) flushLocked() {
	for {
		line, err := w.buf.ReadBytes('\n')
		if err != nil {
			// No complete line yet; keep the remainder buffered.
			w.buf.Write(line)
			return
		}
		text := string(bytes.TrimRight(line, "\r\n"))
		if text != "" && w.log != nil {
			w.log.Debug("upstream stderr", "line", text)
		}
	}
}
