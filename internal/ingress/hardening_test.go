package ingress

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateHostAndOrigin(t *testing.T) {
	if err := ValidateHostAndOrigin(nil, "127.0.0.1:30000", nil, nil); err == nil {
		t.Fatal("expected error for nil request")
	}

	makeReq := func(host string, origins ...string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Host = host
		for _, o := range origins {
			req.Header.Add("Origin", o)
		}
		return req
	}

	tests := []struct {
		name           string
		host           string
		origins        []string
		listenAddr     string
		allowedHosts   []string
		allowedOrigins []string
		wantOK         bool
	}{
		{
			name:       "empty host",
			host:       "",
			listenAddr: "127.0.0.1:30000",
			wantOK:     false,
		},
		{
			name:       "ipv4 loopback matching port",
			host:       "127.0.0.1:30000",
			listenAddr: "127.0.0.1:30000",
			wantOK:     true,
		},
		{
			name:       "localhost no port on explicit port rejected",
			host:       "LOCALHOST",
			listenAddr: "127.0.0.1:30000",
			wantOK:     false,
		},
		{
			name:       "localhost no port on port 80 allowed",
			host:       "LOCALHOST",
			listenAddr: "127.0.0.1:80",
			wantOK:     true,
		},
		{
			name:       "ipv6 loopback matching port",
			host:       "[::1]:30000",
			listenAddr: ":30000",
			wantOK:     true,
		},
		{
			name:       "ipv6 bare host on explicit port rejected",
			host:       "[::1]",
			listenAddr: ":30000",
			wantOK:     false,
		},
		{
			name:       "wrong port",
			host:       "127.0.0.1:30001",
			listenAddr: "127.0.0.1:30000",
			wantOK:     false,
		},
		{
			name:         "allowed host override",
			host:         "mcp.internal:443",
			listenAddr:   "127.0.0.1:30000",
			allowedHosts: []string{"MCP.INTERNAL:443"},
			wantOK:       true,
		},
		{
			name:           "trusted origin",
			host:           "127.0.0.1:30000",
			origins:        []string{"https://app.local"},
			listenAddr:     "127.0.0.1:30000",
			allowedOrigins: []string{"https://APP.local"},
			wantOK:         true,
		},
		{
			name:           "wildcard origin",
			host:           "127.0.0.1:30000",
			origins:        []string{"https://any.example"},
			listenAddr:     "127.0.0.1:30000",
			allowedOrigins: []string{"*"},
			wantOK:         true,
		},
		{
			name:           "smuggled second origin rejected",
			host:           "127.0.0.1:30000",
			origins:        []string{"https://app.local", "https://evil.example"},
			listenAddr:     "127.0.0.1:30000",
			allowedOrigins: []string{"https://app.local"},
			wantOK:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := makeReq(tc.host, tc.origins...)
			err := ValidateHostAndOrigin(
				req, tc.listenAddr, tc.allowedHosts, tc.allowedOrigins,
			)
			if (err == nil) != tc.wantOK {
				t.Fatalf("ValidateHostAndOrigin error = %v, wantOK=%v", err, tc.wantOK)
			}
		})
	}
}
