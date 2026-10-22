package oauth

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/credential"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

type loginResult struct {
	result *auth.AuthorizationResult
	err    error
}

func newTestLoginSession(t *testing.T) *LoginSession {
	t.Helper()
	dir := t.TempDir()
	store := NewStore(dir+"/remote.json", "remote", "https://example.com/mcp")
	session, err := NewLoginSession(context.Background(), LoginOptions{
		Store:    store,
		Server:   "remote",
		Resource: "https://example.com/mcp",
		ClientID: "client",
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestLoginSessionLoopbackCallback(t *testing.T) {
	session := newTestLoginSession(t)
	redirect, err := url.Parse(session.RedirectURL())
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Hostname() != "127.0.0.1" || redirect.Port() == "" || redirect.Port() == "0" {
		t.Fatalf("redirect = %q", session.RedirectURL())
	}
	if redirect.Path == "" {
		t.Fatalf("redirect has no callback path: %q", session.RedirectURL())
	}

	ch := make(chan loginResult, 1)
	go func() {
		result, err := session.fetchAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example/authorize?client_id=client"})
		ch <- loginResult{result: result, err: err}
	}()

	resp, err := http.Get(session.RedirectURL() + "?code=code-1&state=state-1&iss=https%3A%2F%2Fauth.example")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "Authorization received") {
		t.Fatalf("callback body = %q", body)
	}
	got := <-ch
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.result.Code != "code-1" || got.result.State != "state-1" || got.result.Iss != "https://auth.example" {
		t.Fatalf("authorization result = %+v", got.result)
	}
	if session.Saved() {
		t.Fatal("fetch alone should not persist a token")
	}
}

func TestLoginSessionNormalizesLocalhostCallback(t *testing.T) {
	dir := t.TempDir()
	session, err := NewLoginSession(context.Background(), LoginOptions{
		Store:       NewStore(dir+"/remote.json", "remote", "https://example.com/mcp"),
		Server:      "remote",
		Resource:    "https://example.com/mcp",
		RedirectURL: "http://localhost:0/callback",
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	redirect, err := url.Parse(session.RedirectURL())
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Hostname() != "127.0.0.1" {
		t.Fatalf("redirect host = %q, want 127.0.0.1", redirect.Hostname())
	}
}

func TestLoginSessionCallbackError(t *testing.T) {
	session := newTestLoginSession(t)
	ch := make(chan loginResult, 1)
	go func() {
		result, err := session.fetchAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example/authorize"})
		ch <- loginResult{result: result, err: err}
	}()
	resp, err := http.Get(session.RedirectURL() + "?error=access_denied&error_description=user%20denied")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}
	got := <-ch
	if got.err == nil || !strings.Contains(got.err.Error(), "access_denied") {
		t.Fatalf("error = %v", got.err)
	}
}

func TestLoginSessionDuplicateCallback(t *testing.T) {
	session := newTestLoginSession(t)
	ch := make(chan loginResult, 1)
	go func() {
		result, err := session.fetchAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example/authorize"})
		ch <- loginResult{result: result, err: err}
	}()
	first, err := http.Get(session.RedirectURL() + "?code=code-1&state=state-1")
	if err != nil {
		t.Fatal(err)
	}
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first callback status = %d", first.StatusCode)
	}
	if got := <-ch; got.err != nil {
		t.Fatal(got.err)
	}
	second, err := http.Get(session.RedirectURL() + "?code=code-2&state=state-2")
	if err != nil {
		t.Fatal(err)
	}
	second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second callback status = %d", second.StatusCode)
	}
}

func TestLoginSessionTimeout(t *testing.T) {
	dir := t.TempDir()
	session, err := NewLoginSession(context.Background(), LoginOptions{
		Store:    NewStore(dir+"/remote.json", "remote", "https://example.com/mcp"),
		Server:   "remote",
		Resource: "https://example.com/mcp",
		ClientID: "client",
		Timeout:  20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	_, err = session.fetchAuthorizationCode(context.Background(), &auth.AuthorizationArgs{URL: "https://auth.example/authorize"})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("fetch error = %v", err)
	}
}

func TestNewLoginSessionRejectsUnsafeOptions(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir+"/remote.json", "remote", "https://example.com/mcp")
	if _, err := NewLoginSession(context.Background(), LoginOptions{
		Store:        store,
		Server:       "remote",
		Resource:     "https://example.com/mcp",
		ClientSecret: credential.Secret("secret"),
	}); err == nil {
		t.Fatal("expected an error for a client secret without a client ID")
	}
	if _, err := NewLoginSession(context.Background(), LoginOptions{
		Store:       store,
		Server:      "remote",
		Resource:    "https://example.com/mcp",
		ClientID:    "client",
		RedirectURL: "http://example.com/callback",
	}); err == nil {
		t.Fatal("expected an error for a non-loopback redirect URL")
	}
}

func TestCallbackRejectsNonGet(t *testing.T) {
	session := newTestLoginSession(t)
	req, err := http.NewRequest(http.MethodPost, session.RedirectURL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
