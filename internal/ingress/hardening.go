package ingress

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// ValidateHostAndOrigin guards against DNS rebinding and cross-origin browser
// requests on MCP HTTP ingress endpoints.
//
// Called by [HTTPHandler] on both `GET /mcp` and `POST /mcp`. A request passes
// only when:
//   - `r.Host` is non-empty and matches either an entry in allowedHosts
//     (case-insensitive) or a loopback host (`localhost`, `127.0.0.1`, `::1`)
//     whose port (if present in both `r.Host` and listenAddr) matches listenAddr;
//   - any supplied `Origin` header matches an exact case-insensitive entry (or
//     `"*"`) in allowedOrigins. Requests omitting `Origin` (e.g., CLI/native
//     MCP clients) are allowed.
func ValidateHostAndOrigin(r *http.Request, listenAddr string, allowedHosts, allowedOrigins []string) error {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return fmt.Errorf("missing Host header")
	}

	if !isAllowedHost(host, listenAddr, allowedHosts) {
		return fmt.Errorf("forbidden Host header %q (possible DNS rebinding)", host)
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !isAllowedOrigin(origin, allowedOrigins) {
			return fmt.Errorf("forbidden Origin header %q", origin)
		}
	}
	return nil
}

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
		reqHost = strings.Trim(host, "[]")
		reqPort = ""
	}

	isLoopbackName := strings.EqualFold(reqHost, "localhost") ||
		reqHost == "127.0.0.1" ||
		reqHost == "::1"
	if !isLoopbackName {
		return false
	}
	if port != "" && reqPort != "" && reqPort != port {
		return false
	}
	return true
}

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
