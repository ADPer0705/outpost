package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"golang.org/x/sys/unix"
)

const maxControlBodyBytes = 64 * 1024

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

	mu           sync.Mutex
	started      bool
	stopped      bool
	shutdownOnce sync.Once
	shutdownCh   chan struct{}
	serveDone    chan struct{}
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
		shutdownCh: make(chan struct{}),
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

// Start creates the socket's parent directory (`0o700`), validates directory
// ownership and `0o700` permissions, inspects any existing path with `os.Lstat`
// so non-socket files or symlinks are never deleted, probes any existing socket
// with a 200ms Unix dial to detect a live daemon, removes stale sockets, binds
// `socketPath` with permissions `0o600`, enforces `SO_PEERCRED` peer UID checks,
// and serves HTTP requests in a background goroutine.
//
// Called by `internal/daemon.Daemon.Run`.
func (s *Server) Start() error {
	if s == nil {
		return errors.New("control server is nil")
	}
	if s.ctrl == nil {
		return errors.New("control server controller is nil")
	}
	if strings.TrimSpace(s.socketPath) == "" {
		return errors.New("control socket path is empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("control server already started")
	}
	if s.stopped {
		return errors.New("control server already shut down")
	}

	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	if err := validateSocketDir(dir); err != nil {
		return fmt.Errorf("validate socket dir: %w", err)
	}

	if info, err := os.Lstat(s.socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("socket path %s already exists and is not a unix socket", s.socketPath)
		}
		// Check if another daemon is already listening on this socket.
		if conn, dialErr := net.DialTimeout("unix", s.socketPath, 200*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			return fmt.Errorf("another outpost daemon is already listening on %s", s.socketPath)
		}
		if rmErr := os.Remove(s.socketPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove stale unix socket: %w", rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat unix socket: %w", err)
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix socket: %w", err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("chmod unix socket: %w", err)
	}
	ln = &peerCredListener{Listener: ln, expectedUID: uint32(os.Getuid())}

	serveDone := make(chan struct{})
	s.started = true
	s.serveDone = serveDone

	go func() {
		defer close(serveDone)
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "control server error: %v\n", err)
		}
	}()
	return nil
}

// Shutdown signals active streaming handlers (`GET /v1/audit/tail?follow=true`)
// to exit, gracefully shuts down the HTTP server using ctx, waits for the
// serve loop to finish (bounded by ctx), and removes the Unix socket file only
// if this [Server] instance started and bound it.
//
// Called by `internal/daemon.Daemon.Run` during daemon shutdown. Safe to call
// on a nil receiver or before [Server.Start] succeeds.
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
	serveDone := s.serveDone
	s.stopped = true
	s.mu.Unlock()

	if !started {
		return nil
	}

	err := s.httpServer.Shutdown(ctx)
	if serveDone != nil {
		select {
		case <-serveDone:
		case <-ctx.Done():
		}
	}
	_ = os.Remove(s.socketPath)
	return err
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.ctrl.Status()
	if st.Upstreams == nil {
		st.Upstreams = []UpstreamStatus{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpstreams(w http.ResponseWriter, r *http.Request) {
	list := s.ctrl.Upstreams()
	if list == nil {
		list = []UpstreamStatus{}
	}
	writeJSON(w, http.StatusOK, list)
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
		parsed, err := strconv.Atoi(rawLines)
		if err != nil || parsed < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid lines parameter"})
			return
		}
		lines = parsed
	}
	follow := r.URL.Query().Get("follow") == "true" || r.URL.Query().Get("follow") == "1"

	history, stream, unsub := s.ctrl.SubscribeAudit(lines)
	if unsub != nil {
		defer unsub()
	}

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

	if !follow || stream == nil {
		return
	}

	for {
		select {
		case <-s.shutdownCh:
			return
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
	pins := s.ctrl.ListTOFU()
	if pins == nil {
		pins = []TOFUPin{}
	}
	writeJSON(w, http.StatusOK, pins)
}

func (s *Server) handleTOFUAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	switch action {
	case "approve", "revoke", "reset":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown tofu action: " + action})
		return
	}

	var req TOFUActionRequest
	if status, msg := decodeJSONBody(w, r, &req, action == "reset"); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}

	var err error
	switch action {
	case "approve":
		if strings.TrimSpace(req.Tool) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tool is required"})
			return
		}
		err = s.ctrl.ApproveTOFU(req.Tool)
	case "revoke":
		if strings.TrimSpace(req.Tool) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tool is required"})
			return
		}
		err = s.ctrl.RevokeTOFU(req.Tool)
	case "reset":
		err = s.ctrl.ResetTOFU(req.Upstream)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "action": action})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	list := s.ctrl.ListApprovals()
	if list == nil {
		list = []PendingApprovalView{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ApprovalDecisionRequest
	if status, msg := decodeJSONBody(w, r, &req, false); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if err := s.ctrl.DecideApproval(id, req.Approve, req.OTP, req.Reason); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "decided", "id": id, "approve": req.Approve})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	list := s.ctrl.ListSessions()
	if list == nil {
		list = []SessionView{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleResetSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.ctrl.ResetSession(id); err != nil {
		status := http.StatusNotFound
		if strings.Contains(strings.ToLower(err.Error()), "unavailable") {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset", "session_id": id})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(dst)
	if err == nil {
		var extra any
		if trailErr := dec.Decode(&extra); trailErr != io.EOF {
			var maxErr *http.MaxBytesError
			if errors.As(trailErr, &maxErr) {
				return http.StatusRequestEntityTooLarge, "request body too large"
			}
			return http.StatusBadRequest, "invalid request body: trailing data"
		}
		return 0, ""
	}
	if allowEmpty && errors.Is(err, io.EOF) {
		return 0, ""
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return http.StatusRequestEntityTooLarge, "request body too large"
	}
	return http.StatusBadRequest, "invalid request body"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func validateSocketDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("socket dir %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("socket dir %s has unsafe permissions %04o (want 0700)", dir, perm)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("unable to inspect socket dir ownership")
	}
	if uid := uint32(os.Getuid()); stat.Uid != uid {
		return fmt.Errorf("socket dir %s is owned by uid %d (want %d)", dir, stat.Uid, uid)
	}
	return nil
}

type peerCredListener struct {
	net.Listener
	expectedUID uint32
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := verifyPeerUID(conn, l.expectedUID); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func verifyPeerUID(conn net.Conn, expectedUID uint32) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("unexpected non-unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if cred == nil || cred.Uid != expectedUID {
		return errors.New("unauthorized peer uid")
	}
	return nil
}
