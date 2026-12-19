package ui

import (
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const (
	// maxAPIRequestBodyBytes bounds JSON request bodies on /api/* endpoints to 4 MiB.
	maxAPIRequestBodyBytes = 4 * 1024 * 1024

	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// ValidateLoopbackAddr verifies that addr is a valid host:port whose host is
// strictly a loopback address (127.0.0.1, ::1, or localhost) with port 0..65535.
func ValidateLoopbackAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid ui listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid ui listen address %q: port must be an integer between 0 and 65535", addr)
	}
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" {
		return nil
	}
	return fmt.Errorf("invalid ui listen address %q: host must be loopback (127.0.0.1, ::1, or localhost)", addr)
}

func isAPIPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	cleaned := path.Clean(rawPath)
	return cleaned == "/api" || strings.HasPrefix(cleaned, "/api/")
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func hostAndOriginGuard(s *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		boundAddr := s.BoundAddr()
		if boundAddr == "" {
			boundAddr = s.listenAddr
		}
		configuredHost := s.ConfiguredHost()
		_, boundPort, splitErr := net.SplitHostPort(boundAddr)

		hostOK := false
		if r.Host != "" {
			if strings.EqualFold(r.Host, boundAddr) {
				hostOK = true
			} else if strings.EqualFold(configuredHost, "localhost") && splitErr == nil &&
				strings.EqualFold(r.Host, "localhost:"+boundPort) {
				hostOK = true
			}
		}
		if !hostOK {
			if isAPIPath(r.URL.Path) {
				writeErrorJSON(w, http.StatusForbidden, "forbidden host header")
				return
			}
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}

		if isAPIPath(r.URL.Path) {
			if origin := r.Header.Get("Origin"); origin != "" {
				expectedOrigin := "http://" + r.Host
				if !strings.EqualFold(origin, expectedOrigin) {
					writeErrorJSON(w, http.StatusForbidden, "forbidden origin")
					return
				}
			}
			if secFetchSite := r.Header.Get("Sec-Fetch-Site"); secFetchSite != "" {
				if !strings.EqualFold(secFetchSite, "same-origin") &&
					!strings.EqualFold(secFetchSite, "none") {
					writeErrorJSON(w, http.StatusForbidden, "forbidden cross-site request")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func requireAuthAndCSRF(sessions *SessionManager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAPIPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		cleaned := path.Clean(r.URL.Path)
		isMutation := r.Method != http.MethodGet && r.Method != http.MethodHead

		if isMutation {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				writeErrorJSON(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
			}
		}

		isAuthExchange := r.Method == http.MethodPost && cleaned == "/api/auth/exchange"
		isAuthSession := (r.Method == http.MethodGet || r.Method == http.MethodHead) && cleaned == "/api/auth/session"

		if !isAuthExchange && !isAuthSession {
			cookie, err := r.Cookie(SessionCookieName)
			if err != nil || sessions == nil {
				writeErrorJSON(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if _, ok := sessions.ValidateSession(cookie.Value); !ok {
				writeErrorJSON(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if isMutation {
				csrf := r.Header.Get(CSRFHeaderName)
				if !sessions.ValidateCSRF(cookie.Value, csrf) {
					writeErrorJSON(w, http.StatusForbidden, "invalid or missing CSRF token")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeErrorJSON(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
