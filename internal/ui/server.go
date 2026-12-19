package ui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/web"
)

// Server serves the hardened loopback Outpost Web UI SPA and `/api/*` endpoints.
type Server struct {
	adminSvc       *admin.Service
	listenAddr     string
	configuredHost string
	assets         fs.FS
	sessions       *SessionManager
	httpServer     *http.Server

	mu           sync.RWMutex
	started      bool
	stopped      bool
	boundAddr    string
	ln           net.Listener
	serveDone    chan struct{}
	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

// NewServer constructs a hardened loopback UI Server bound to listenAddr.
// Non-loopback addresses are rejected via ValidateLoopbackAddr. If assets is
// nil, web.DistFS is used.
func NewServer(adminSvc *admin.Service, listenAddr string, assets fs.FS) (*Server, error) {
	if err := ValidateLoopbackAddr(listenAddr); err != nil {
		return nil, err
	}
	trimmedAddr := strings.TrimSpace(listenAddr)
	host, _, _ := net.SplitHostPort(trimmedAddr)
	if assets == nil {
		assets = web.DistFS
	}

	s := &Server{
		adminSvc:       adminSvc,
		listenAddr:     trimmedAddr,
		configuredHost: strings.TrimSpace(host),
		assets:         assets,
		sessions:       NewSessionManager(),
		shutdownCh:     make(chan struct{}),
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	handler := securityHeaders(hostAndOriginGuard(s, requireAuthAndCSRF(s.sessions, mux)))
	s.httpServer = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s, nil
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// Auth
	mux.HandleFunc("POST /api/auth/exchange", s.handleAuthExchange)
	mux.HandleFunc("GET /api/auth/session", s.handleAuthSession)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)

	// Overview & Daemon
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("POST /api/reload", s.handleReload)
	mux.HandleFunc("POST /api/init", s.handleInit)

	// Approvals & TOTP
	mux.HandleFunc("GET /api/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /api/approvals/{id}/decide", s.handleDecideApproval)
	mux.HandleFunc("GET /api/totp/status", s.handleTOTPStatus)
	mux.HandleFunc("POST /api/totp/init", s.handleInitTOTP)

	// Audit & Sessions
	mux.HandleFunc("GET /api/audit/stream", s.handleAuditStream)
	mux.HandleFunc("POST /api/audit/verify", s.handleAuditVerify)
	mux.HandleFunc("GET /api/sessions", s.handleListSessions)
	mux.HandleFunc("POST /api/sessions/{id}/reset", s.handleResetSession)

	// Upstreams, TOFU & Tools
	mux.HandleFunc("GET /api/upstreams", s.handleListUpstreams)
	mux.HandleFunc("POST /api/upstreams", s.handleAddUpstream)
	mux.HandleFunc("PUT /api/upstreams/{name}", s.handleUpdateUpstream)
	mux.HandleFunc("DELETE /api/upstreams/{name}", s.handleDeleteUpstream)
	mux.HandleFunc("POST /api/upstreams/{name}/{action}", s.handleUpstreamAction)
	mux.HandleFunc("GET /api/tofu", s.handleListTOFU)
	mux.HandleFunc("GET /api/tools", s.handleListTools)
	mux.HandleFunc("POST /api/tofu/{action}", s.handleTOFUAction)

	// Policies
	mux.HandleFunc("GET /api/policies", s.handleListPolicies)
	mux.HandleFunc("POST /api/policies", s.handleAddPolicy)
	mux.HandleFunc("PUT /api/policies/{name}", s.handleUpdatePolicy)
	mux.HandleFunc("DELETE /api/policies/{name}", s.handleDeletePolicy)
	mux.HandleFunc("POST /api/policies/{name}/rules", s.handleAddPolicyRule)
	mux.HandleFunc("PUT /api/policies/{name}/rules/reorder", s.handleReorderPolicyRules)
	mux.HandleFunc("PUT /api/policies/{name}/rules/{index}", s.handleUpdatePolicyRule)
	mux.HandleFunc("DELETE /api/policies/{name}/rules/{index}", s.handleDeletePolicyRule)
	mux.HandleFunc("POST /api/policies/check", s.handleCheckPolicy)

	// Clients
	mux.HandleFunc("GET /api/clients", s.handleListClients)
	mux.HandleFunc("POST /api/clients", s.handleAddClient)
	mux.HandleFunc("PUT /api/clients/{id}", s.handleUpdateClient)
	mux.HandleFunc("POST /api/clients/{id}/rotate", s.handleRotateClientToken)
	mux.HandleFunc("DELETE /api/clients/{id}", s.handleDeleteClient)

	// Write-Only Vault
	mux.HandleFunc("GET /api/secrets", s.handleListSecrets)
	mux.HandleFunc("PUT /api/secrets/{name}", s.handleSetSecret)
	mux.HandleFunc("DELETE /api/secrets/{name}", s.handleDeleteSecret)

	// Doctor, Model & Config
	mux.HandleFunc("GET /api/doctor", s.handleDoctor)
	mux.HandleFunc("POST /api/doctor/scan-mcp", s.handleScanMCP)
	mux.HandleFunc("POST /api/doctor/waivers", s.handleAddWaiver)
	mux.HandleFunc("DELETE /api/doctor/waivers", s.handleDeleteWaiver)
	mux.HandleFunc("GET /api/model", s.handleModelStatus)
	mux.HandleFunc("POST /api/model/pull", s.handleModelPull)
	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("POST /api/config/validate-raw", s.handleValidateRawConfig)
	mux.HandleFunc("PUT /api/config/settings", s.handleUpdateSettings)
	mux.HandleFunc("PUT /api/config/raw", s.handleSaveRawConfig)

	// Unknown /api/* routes always return 404 JSON.
	mux.HandleFunc("/api/", s.handleAPINotFound)

	// Static assets & SPA fallback.
	mux.HandleFunc("/", s.handleSPAOrStatic)
}

// Start binds the TCP loopback listener and begins serving HTTP requests in a
// background goroutine, returning the resolved host:port address.
func (s *Server) Start() (string, error) {
	if s == nil {
		return "", errors.New("ui server is nil")
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return "", errors.New("ui server already started")
	}
	if s.stopped {
		s.mu.Unlock()
		return "", errors.New("ui server already shut down")
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen ui server on %s: %w", s.listenAddr, err)
	}

	bound := ln.Addr().String()
	serveDone := make(chan struct{})

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		_ = ln.Close()
		return "", errors.New("ui server already shut down")
	}
	s.boundAddr = bound
	s.ln = ln
	s.started = true
	s.serveDone = serveDone
	s.mu.Unlock()

	go func() {
		defer close(serveDone)
		_ = s.httpServer.Serve(ln)
	}()
	return bound, nil
}

// MintBootstrapURL mints a single-use bootstrap token and formats the browser
// URL containing the `#bootstrap=<64-hex>` fragment.
func (s *Server) MintBootstrapURL() (string, error) {
	if s == nil || s.sessions == nil {
		return "", errors.New("ui server unavailable")
	}
	token, err := s.sessions.MintBootstrapToken()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://%s/#bootstrap=%s", s.displayHostPort(), token), nil
}

func (s *Server) displayHostPort() string {
	bound := s.BoundAddr()
	if bound == "" {
		bound = s.listenAddr
	}
	if strings.EqualFold(s.configuredHost, "localhost") {
		if _, port, err := net.SplitHostPort(bound); err == nil {
			return net.JoinHostPort("localhost", port)
		}
	}
	return bound
}

// BoundAddr returns the active bound listener address (empty before Start).
func (s *Server) BoundAddr() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.boundAddr
}

// ConfiguredHost returns the configured loopback hostname from listenAddr.
func (s *Server) ConfiguredHost() string {
	if s == nil {
		return ""
	}
	return s.configuredHost
}

// SessionManager returns the server's SessionManager.
func (s *Server) SessionManager() *SessionManager {
	if s == nil {
		return nil
	}
	return s.sessions
}

// Handler returns the root HTTP handler (security + host/origin + auth/CSRF + mux).
func (s *Server) Handler() http.Handler {
	if s == nil || s.httpServer == nil {
		return nil
	}
	return s.httpServer.Handler
}

// Shutdown signals active streams to stop and gracefully shuts down the HTTP
// server within ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.shutdownOnce.Do(func() {
		if s.shutdownCh != nil {
			close(s.shutdownCh)
		}
	})

	s.mu.Lock()
	started := s.started
	alreadyStopped := s.stopped
	serveDone := s.serveDone
	s.stopped = true
	s.mu.Unlock()

	if !started || alreadyStopped {
		return nil
	}

	err := s.httpServer.Shutdown(ctx)
	if serveDone != nil {
		select {
		case <-serveDone:
		case <-ctx.Done():
		}
	}
	return err
}
