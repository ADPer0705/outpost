package ingress

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// =============================================================================
// Host & Origin validation
// =============================================================================

// ValidateHostAndOrigin guards against DNS rebinding and cross-origin browser
// requests on MCP HTTP ingress endpoints.
//
// Called by [HTTPHandler] on both `GET /mcp` and `POST /mcp`. A request passes
// only when:
//   - `r.Host` is non-empty and matches either an entry in allowedHosts
//     (case-insensitive) or a loopback host (`localhost`, `127.0.0.1`, `::1`)
//     whose port matches listenAddr's port whenever listenAddr specifies one
//     (except omitting the port is allowed when listenAddr uses 80 or 443);
//   - any supplied `Origin` header matches an exact case-insensitive entry (or
//     `"*"`) in allowedOrigins. Requests omitting `Origin` (e.g., CLI/native
//     MCP clients) are allowed.
func ValidateHostAndOrigin(
	r *http.Request,
	listenAddr string,
	allowedHosts, allowedOrigins []string,
) error {
	if r == nil {
		return fmt.Errorf("missing HTTP request")
	}

	host := strings.TrimSpace(r.Host)
	if host == "" {
		return fmt.Errorf("missing Host header")
	}

	if !isAllowedHost(host, listenAddr, allowedHosts) {
		return fmt.Errorf("forbidden Host header %q (possible DNS rebinding)", host)
	}

	for _, rawOrigin := range r.Header.Values("Origin") {
		origin := strings.TrimSpace(rawOrigin)
		if origin == "" {
			continue
		}
		if !isAllowedOrigin(origin, allowedOrigins) {
			return fmt.Errorf("forbidden Origin header %q", origin)
		}
	}
	return nil
}

// isAllowedHost reports whether host matches extraAllowed (case-insensitive) or
// resolves to a loopback address on the port bound by listenAddr.
func isAllowedHost(host, listenAddr string, extraAllowed []string) bool {
	for _, h := range extraAllowed {
		if strings.EqualFold(host, strings.TrimSpace(h)) {
			return true
		}
	}

	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		port = ""
	}

	reqHost, reqPort, splitErr := net.SplitHostPort(host)
	if splitErr != nil {
		reqHost = host
		if strings.HasPrefix(reqHost, "[") && strings.HasSuffix(reqHost, "]") {
			reqHost = reqHost[1 : len(reqHost)-1]
		}
		reqPort = ""
	}

	isLoopbackName := strings.EqualFold(reqHost, "localhost") ||
		reqHost == "127.0.0.1" ||
		reqHost == "::1"
	if !isLoopbackName {
		return false
	}
	if port != "" && reqPort != port && !(reqPort == "" && (port == "80" || port == "443")) {
		return false
	}
	return true
}

// isAllowedOrigin reports whether origin matches an entry in allowed or `"*"`.
func isAllowedOrigin(origin string, allowed []string) bool {
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if a == "*" || strings.EqualFold(origin, a) {
			return true
		}
	}
	return false
}
