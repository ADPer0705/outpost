package upstream

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestHeaderTransportAddsHeadersWithoutMutatingRequest(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	transport := &headerTransport{
		base:    http.DefaultTransport,
		headers: map[string]string{"Authorization": "Bearer test", "X-Outpost": "yes"},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = nil // round-tripping must tolerate a request with no header map
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got.Get("Authorization") != "Bearer test" || got.Get("X-Outpost") != "yes" {
		t.Fatalf("upstream headers = %v", got)
	}
	if req.Header != nil {
		t.Fatalf("RoundTrip mutated the caller's headers: %v", req.Header)
	}
}

func TestMergeEnvOverridesAndIsDeterministic(t *testing.T) {
	got := mergeEnv([]string{"B=2", "A=1"}, map[string]string{"A": "override", "C": "3"})
	want := []string{"B=2", "A=override", "C=3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeEnv = %v, want %v", got, want)
	}
}

func TestBuildTransportRejectsInvalidHTTPURL(t *testing.T) {
	if _, err := buildTransport("remote", config.Server{
		Transport: config.TransportHTTP,
		URL:       "localhost:3000/mcp",
	}, slog.Default()); err == nil {
		t.Fatal("expected an error for a relative HTTP URL")
	}
}
