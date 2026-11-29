package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
)

// Controller defines the daemon operations exposed by [Server] over the local
// Unix domain socket control plane.
//
// In production, `internal/daemon.Daemon` implements Controller. Because HTTP
// handlers invoke Controller methods from concurrent request goroutines,
// implementations must be safe for concurrent use.
type Controller interface {
	// Status returns the daemon's current metadata and supervised upstream snapshots.
	Status() DaemonStatus
	// Upstreams returns current status snapshots for all configured upstreams.
	Upstreams() []UpstreamStatus
	// StartUpstream starts the named upstream server, respecting ctx during launch.
	StartUpstream(ctx context.Context, name string) error
	// StopUpstream stops the named upstream server.
	StopUpstream(name string) error
	// RestartUpstream stops and restarts the named upstream server.
	RestartUpstream(ctx context.Context, name string) error
	// Reload reloads configuration and runtime secrets without dropping active listeners.
	Reload() error
	// SubscribeAudit returns up to lines recent buffered audit events, a live
	// stream channel for subsequent events, and an idempotent unsubscribe callback.
	SubscribeAudit(lines int) ([]audit.Event, <-chan audit.Event, func())
	// ListTOFU returns all recorded TOFU tool pins, or nil/empty if disabled.
	ListTOFU() []TOFUPin
	// ApproveTOFU promotes a quarantined pin identified by qualifiedTool ("<upstream>__<tool>").
	ApproveTOFU(qualifiedTool string) error
	// RevokeTOFU manually quarantines a pin identified by qualifiedTool ("<upstream>__<tool>").
	RevokeTOFU(qualifiedTool string) error
	// ResetTOFU deletes TOFU pins for upstream, or all pins when upstream is empty.
	ResetTOFU(upstream string) error
	// ListApprovals returns currently suspended HITL tool calls awaiting an operator decision.
	ListApprovals() []PendingApprovalView
	// DecideApproval resolves a pending HITL approval request by ID, verifying otp when required.
	DecideApproval(id string, approve bool, otp, reason string) error
	// ListSessions returns snapshots of active client sessions and their risk/taint state.
	ListSessions() []SessionView
	// ResetSession clears risk and taint state for the matching session ID or session key.
	ResetSession(id string) error
}

// Server exposes [Controller] operations over an HTTP-over-Unix-domain-socket
// control plane (`admin.sock`).
//
// Created by [NewServer], started by `internal/daemon` (`Daemon.Run`), and
// queried by [Client].
type Server struct {
	socketPath string
	ctrl       Controller
	httpServer *http.Server
	listener   net.Listener
}

// NewServer constructs a [Server] bound to socketPath and backed by ctrl,
// registering all `/v1/*` control plane HTTP handlers on an isolated
// `*http.ServeMux`.
//
// Called by `internal/daemon.New`. `ReadHeaderTimeout` is set to 5 seconds,
// while `ReadTimeout` and `WriteTimeout` are left unset to support long-lived
// `GET /v1/audit/tail?follow=true` NDJSON streams. Call [Server.Start] to begin
// listening.
func NewServer(socketPath string, ctrl Controller) *Server {
	mux := http.NewServeMux()
	s := &Server{
		socketPath: socketPath,
		ctrl:       ctrl,
		httpServer: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		},
	}

	mux.HandleFunc("GET /v1/status", s.handleStatus)
	mux.HandleFunc("GET /v1/upstreams", s.handleUpstreams)
	mux.HandleFunc("POST /v1/upstreams/{name}/{action}", s.handleUpstreamAction)
	mux.HandleFunc("POST /v1/reload", s.handleReload)
	mux.HandleFunc("GET /v1/audit/tail", s.handleAuditTail)
	mux.HandleFunc("GET /v1/tofu", s.handleListTOFU)
	mux.HandleFunc("POST /v1/tofu/{action}", s.handleTOFUAction)
	mux.HandleFunc("GET /v1/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /v1/approvals/{id}/decide", s.handleDecideApproval)
	mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	mux.HandleFunc("POST /v1/sessions/{id}/reset", s.handleResetSession)

	return s
}

// Start creates the socket's parent directory (`0o700`), verifies no active
// daemon is already listening on the socket, removes any stale socket file,
// listens on Unix domain socket `socketPath` with permissions `0o600`, and
// serves HTTP requests in a background goroutine.
//
// Called by `internal/daemon.Daemon.Run`. Because `os.Chmod` runs after
// `net.Listen`, socket paths should reside inside a `0o700` directory such as
// `$XDG_RUNTIME_DIR/outpost` rather than a shared directory like `/tmp`.
func (s *Server) Start() error {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o700); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}

	// Check if another daemon is already listening on this socket
	if conn, err := net.DialTimeout("unix", s.socketPath, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		return fmt.Errorf("another outpost daemon is already listening on %s", s.socketPath)
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix socket: %w", err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod unix socket: %w", err)
	}
	s.listener = ln

	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "control server error: %v\n", err)
		}
	}()
	return nil
}

// Shutdown gracefully stops the HTTP server using ctx and removes the Unix
// socket file on disk.
//
// Called by `internal/daemon.Daemon.Run` during daemon shutdown.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	_ = os.Remove(s.socketPath)
	return err
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.Status())
}

func (s *Server) handleUpstreams(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.Upstreams())
}

func (s *Server) handleUpstreamAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.PathValue("action")

	var err error
	switch action {
	case "start":
		err = s.ctrl.StartUpstream(r.Context(), name)
	case "stop":
		err = s.ctrl.StopUpstream(name)
	case "restart":
		err = s.ctrl.RestartUpstream(r.Context(), name)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action: " + action})
		return
	}

	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "upstream": name, "action": action})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if err := s.ctrl.Reload(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

func (s *Server) handleAuditTail(w http.ResponseWriter, r *http.Request) {
	lines := 20
	if rawLines := r.URL.Query().Get("lines"); rawLines != "" {
		if parsed, err := strconv.Atoi(rawLines); err == nil && parsed >= 0 {
			lines = parsed
		}
	}
	follow := r.URL.Query().Get("follow") == "true" || r.URL.Query().Get("follow") == "1"

	history, stream, unsub := s.ctrl.SubscribeAudit(lines)
	defer unsub()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for _, ev := range history {
		if err := enc.Encode(ev); err != nil {
			return
		}
	}
	_ = rc.Flush()

	if !follow {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-stream:
			if !ok {
				return
			}
			if err := enc.Encode(ev); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (s *Server) handleListTOFU(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.ListTOFU())
}

func (s *Server) handleTOFUAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req TOFUActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	var err error
	switch action {
	case "approve":
		err = s.ctrl.ApproveTOFU(req.Tool)
	case "revoke":
		err = s.ctrl.RevokeTOFU(req.Tool)
	case "reset":
		err = s.ctrl.ResetTOFU(req.Upstream)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown tofu action: " + action})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "action": action})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.ListApprovals())
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req ApprovalDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := s.ctrl.DecideApproval(id, req.Approve, req.OTP, req.Reason); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "decided", "id": id, "approve": req.Approve})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.ListSessions())
}

func (s *Server) handleResetSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.ctrl.ResetSession(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset", "session_id": id})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}
