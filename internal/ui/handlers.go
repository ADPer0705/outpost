package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
)

// =============================================================================
// Auth Handlers
// =============================================================================

func (s *Server) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	sessionID, csrfToken, err := s.sessions.ExchangeBootstrap(strings.TrimSpace(req.Token))
	if err != nil {
		writeErrorJSON(w, http.StatusUnauthorized, err.Error())
		return
	}
	SetSessionCookie(w, sessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    csrfToken,
	})
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || s.sessions == nil {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	csrfToken, ok := s.sessions.ValidateSession(cookie.Value)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    csrfToken,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil && s.sessions != nil {
		s.sessions.RevokeSession(cookie.Value)
	}
	ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// =============================================================================
// Overview & Daemon Handlers
// =============================================================================

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	res, err := s.adminSvc.Overview(r.Context())
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	if err := s.adminSvc.ReloadDaemon(); err != nil {
		if s.adminSvc != nil && s.adminSvc.IsDaemonUnreachable(err) {
			writeErrorJSON(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if isValidationOrStrictError(err) {
			writeErrorJSON(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeErrorJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Force bool `json:"force"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.Init(req.Force)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// =============================================================================
// Approvals & TOTP Handlers
// =============================================================================

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	approvals, online, err := s.adminSvc.ListApprovals()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approvals":     approvals,
		"daemon_online": online,
	})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Approve bool   `json:"approve"`
		OTP     string `json:"otp"`
		Reason  string `json:"reason"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	if err := s.adminSvc.DecideApproval(id, req.Approve, req.OTP, req.Reason); err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "decided",
		"id":      id,
		"approve": req.Approve,
	})
}

func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	configured, err := s.adminSvc.TOTPStatus()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"configured": configured})
}

func (s *Server) handleInitTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account *string `json:"account"`
		Force   bool    `json:"force"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	account := "admin"
	if req.Account != nil {
		account = *req.Account
	}
	res, err := s.adminSvc.InitTOTP(account, req.Force, false)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// =============================================================================
// Audit & Session Handlers
// =============================================================================

func (s *Server) handleAuditStream(w http.ResponseWriter, r *http.Request) {
	lines := 100
	if rawLines := strings.TrimSpace(r.URL.Query().Get("lines")); rawLines != "" {
		parsed, err := strconv.Atoi(rawLines)
		if err != nil || parsed < 0 {
			writeErrorJSON(w, http.StatusBadRequest, "invalid lines parameter")
			return
		}
		lines = parsed
	}
	follow := true
	if rawFollow := strings.TrimSpace(r.URL.Query().Get("follow")); rawFollow != "" {
		parsed, err := strconv.ParseBool(rawFollow)
		if err != nil {
			writeErrorJSON(w, http.StatusBadRequest, "invalid follow parameter")
			return
		}
		follow = parsed
	}

	if s.adminSvc == nil {
		writeErrorJSON(w, http.StatusInternalServerError, "admin service unavailable")
		return
	}

	client, err := s.adminSvc.ControlClient()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	defer client.Close()

	_, stErr := client.Status()
	if stErr != nil {
		if !s.adminSvc.ExplicitSocket && s.adminSvc.IsDaemonUnreachable(stErr) {
			events, tailErr := s.adminSvc.TailAuditFile(lines)
			if tailErr != nil {
				if errors.Is(tailErr, os.ErrNotExist) {
					events = []audit.Event{}
				} else {
					writeAdminError(w, s.adminSvc, tailErr)
					return
				}
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Outpost-Stream-Mode", "offline")
			w.WriteHeader(http.StatusOK)

			rc := http.NewResponseController(w)
			enc := json.NewEncoder(w)
			enc.SetEscapeHTML(false)
			for _, ev := range events {
				if err := enc.Encode(ev); err != nil {
					return
				}
			}
			_ = rc.Flush()
			return
		}
		writeAdminError(w, s.adminSvc, stErr)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Outpost-Stream-Mode", "live")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	_ = rc.Flush()

	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()

	evCh := make(chan audit.Event, 64)
	errCh := make(chan error, 1)

	go func() {
		errCh <- client.StreamAudit(streamCtx, lines, follow, func(ev audit.Event) error {
			select {
			case evCh <- ev:
				return nil
			case <-streamCtx.Done():
				return streamCtx.Err()
			}
		})
	}()

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	var heartbeatCh <-chan time.Time
	if follow {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		heartbeatCh = ticker.C
	}

	for {
		select {
		case <-s.shutdownCh:
			cancelStream()
			<-errCh
			return
		case <-r.Context().Done():
			cancelStream()
			<-errCh
			return
		case ev := <-evCh:
			if err := enc.Encode(ev); err != nil {
				cancelStream()
				<-errCh
				return
			}
			_ = rc.Flush()
		case <-heartbeatCh:
			if _, err := w.Write([]byte("\n")); err != nil {
				cancelStream()
				<-errCh
				return
			}
			_ = rc.Flush()
		case <-errCh:
			for {
				select {
				case ev := <-evCh:
					if err := enc.Encode(ev); err != nil {
						return
					}
				default:
					_ = rc.Flush()
					return
				}
			}
		}
	}
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File string `json:"file"`
		Pub  string `json:"pub"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.VerifyAuditChain(req.File, req.Pub)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) ||
			strings.Contains(strings.ToLower(err.Error()), "not configured") {
			writeErrorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, online, err := s.adminSvc.ListSessions()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions":      sessions,
		"daemon_online": online,
	})
}

func (s *Server) handleResetSession(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	id := r.PathValue("id")
	if err := s.adminSvc.ResetSession(id); err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":     "reset",
		"session_id": id,
	})
}

// =============================================================================
// Upstreams, TOFU & Tools Handlers
// =============================================================================

func (s *Server) handleListUpstreams(w http.ResponseWriter, r *http.Request) {
	upstreams, online, err := s.adminSvc.ListUpstreams()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"upstreams":     upstreams,
		"daemon_online": online,
	})
}

func (s *Server) handleAddUpstream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string                `json:"name"`
		Config   config.UpstreamConfig `json:"config"`
		NoReload bool                  `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpsertUpstream(req.Name, req.Config, true, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":   "added",
		"name":     strings.TrimSpace(req.Name),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleUpdateUpstream(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Config   config.UpstreamConfig `json:"config"`
		NoReload bool                  `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpsertUpstream(name, req.Config, false, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "updated",
		"name":     strings.TrimSpace(name),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleDeleteUpstream(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		NoReload bool `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.DeleteUpstream(name, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpstreamAction(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	name := r.PathValue("name")
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	if err := s.adminSvc.UpstreamAction(r.Context(), name, action); err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "ok",
		"upstream": name,
		"action":   action,
	})
}

func (s *Server) handleListTOFU(w http.ResponseWriter, r *http.Request) {
	res, err := s.adminSvc.ListTOFU()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListTools(w http.ResponseWriter, r *http.Request) {
	tools, online, err := s.adminSvc.ListTools()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":         tools,
		"daemon_online": online,
	})
}

func (s *Server) handleTOFUAction(w http.ResponseWriter, r *http.Request) {
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	switch action {
	case "approve", "revoke", "reset":
	default:
		writeErrorJSON(w, http.StatusBadRequest, "unknown tofu action: "+action)
		return
	}

	var req struct {
		Tool     string `json:"tool"`
		Upstream string `json:"upstream"`
	}
	if status, msg := decodeJSONBody(r, &req, action == "reset"); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}

	var err error
	switch action {
	case "approve":
		err = s.adminSvc.ApproveTOFU(req.Tool)
	case "revoke":
		err = s.adminSvc.RevokeTOFU(req.Tool)
	case "reset":
		err = s.adminSvc.ResetTOFU(req.Upstream)
	}
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"action": action,
	})
}

// =============================================================================
// Policy Handlers
// =============================================================================

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.adminSvc.ListPolicies()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
}

func (s *Server) handleAddPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Default  string `json:"default"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpsertPolicy(req.Name, req.Default, true, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":   "added",
		"name":     strings.TrimSpace(req.Name),
		"default":  strings.ToLower(strings.TrimSpace(req.Default)),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Default  string `json:"default"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpsertPolicy(name, req.Default, false, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "updated",
		"name":     strings.TrimSpace(name),
		"default":  strings.ToLower(strings.TrimSpace(req.Default)),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		NoReload bool `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.DeletePolicy(name, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "deleted",
		"name":     strings.TrimSpace(name),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleAddPolicyRule(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Rule     config.PolicyRule `json:"rule"`
		At       *int              `json:"at"`
		NoReload bool              `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	atIdx := -1
	if req.At != nil {
		if *req.At < 0 {
			writeErrorJSON(w, http.StatusBadRequest, "rule index must be >= 0")
			return
		}
		atIdx = *req.At
	}
	idx, res, err := s.adminSvc.AddRule(name, req.Rule, atIdx, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":   "added",
		"policy":   strings.TrimSpace(name),
		"index":    idx,
		"rule":     req.Rule,
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleReorderPolicyRules(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Order    []int `json:"order"`
		NoReload bool  `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.ReorderRules(name, req.Order, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "reordered",
		"policy":   strings.TrimSpace(name),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleUpdatePolicyRule(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErrorJSON(w, http.StatusBadRequest, "invalid rule index")
		return
	}
	var req struct {
		Rule     config.PolicyRule `json:"rule"`
		NoReload bool              `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpdateRule(name, idx, req.Rule, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "updated",
		"policy":   strings.TrimSpace(name),
		"index":    idx,
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleDeletePolicyRule(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErrorJSON(w, http.StatusBadRequest, "invalid rule index")
		return
	}
	var req struct {
		NoReload bool `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.DeleteRule(name, idx, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "deleted",
		"policy":   strings.TrimSpace(name),
		"index":    idx,
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleCheckPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID string `json:"client_id"`
		Upstream string `json:"upstream"`
		Tool     string `json:"tool"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.CheckPolicy(req.ClientID, req.Upstream, req.Tool)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// =============================================================================
// Client Handlers
// =============================================================================

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	clients, err := s.adminSvc.ListClients()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients})
}

func (s *Server) handleAddClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		Policy   string `json:"policy"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.AddClient(req.ID, req.Policy, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Policy   string `json:"policy"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.SetClientPolicy(id, req.Policy, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "updated",
		"id":       strings.TrimSpace(id),
		"policy":   strings.TrimSpace(req.Policy),
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleRotateClientToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		NoReload bool `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.RotateClientToken(id, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		NoReload bool `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.DeleteClient(id, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "deleted",
		"id":       strings.TrimSpace(id),
		"reloaded": res.Reloaded,
	})
}

// =============================================================================
// Write-Only Vault Handlers
// =============================================================================

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	entries, err := s.adminSvc.ListSecrets()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": entries})
}

func (s *Server) handleSetSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Value    string `json:"value"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.SetSecret(name, req.Value, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "stored",
		"name":     name,
		"ref":      "secret://" + name,
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	if err := s.adminSvc.DeleteSecret(name); err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "deleted",
		"name":   name,
	})
}

// =============================================================================
// Doctor, Model & Config Handlers
// =============================================================================

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var opts admin.DoctorOptions

	if rawStrict := strings.TrimSpace(q.Get("strict")); rawStrict != "" {
		strict, err := strconv.ParseBool(rawStrict)
		if err != nil {
			writeErrorJSON(w, http.StatusBadRequest, "invalid strict parameter")
			return
		}
		opts.Strict = strict
	}

	if rawOnly, hasOnly := q["only"]; hasOnly && len(rawOnly) > 0 && strings.TrimSpace(rawOnly[0]) != "" {
		for _, part := range strings.Split(rawOnly[0], ",") {
			cat := strings.ToLower(strings.TrimSpace(part))
			switch cat {
			case "host":
				opts.Host = true
			case "config":
				opts.Config = true
			case "detector":
				opts.Detector = true
			case "security":
				opts.Security = true
			default:
				writeErrorJSON(w, http.StatusBadRequest, "invalid only category: "+cat)
				return
			}
		}
	} else {
		opts.Host = true
		opts.Config = true
		opts.Detector = true
		opts.Security = true
	}

	opts.MCPJSONPath = strings.TrimSpace(q.Get("mcp_json"))
	if opts.MCPJSONPath != "" && !opts.Security {
		writeErrorJSON(w, http.StatusBadRequest, "mcp_json requires the security category")
		return
	}

	res, err := s.adminSvc.RunDoctor(r.Context(), opts)
	if err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleScanMCP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	findings, err := s.adminSvc.ScanMCPJSON(req.Path, []byte(req.Content))
	if err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

func (s *Server) handleAddWaiver(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Target   string `json:"target"`
		Reason   string `json:"reason"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.AddAcceptedRisk(config.AcceptedRiskConfig{
		Code:   req.Code,
		Target: req.Target,
		Reason: req.Reason,
	}, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "added",
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleDeleteWaiver(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Target   string `json:"target"`
		NoReload bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.RemoveAcceptedRisk(req.Code, req.Target, req.NoReload)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "deleted",
		"reloaded": res.Reloaded,
	})
}

func (s *Server) handleModelStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.adminSvc.ModelStatus()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type modelPullProgress struct {
	file    string
	written int64
	total   int64
}

type modelPullDone struct {
	res detector.Resolved
	err error
}

func (s *Server) handleModelPull(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if status, msg := decodeJSONBody(r, &req, true); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	if s.adminSvc == nil {
		writeErrorJSON(w, http.StatusInternalServerError, "admin service unavailable")
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	_ = rc.Flush()

	pullCtx, cancelPull := context.WithCancel(r.Context())
	defer cancelPull()

	progCh := make(chan modelPullProgress, 64)
	doneCh := make(chan modelPullDone, 1)

	go func() {
		res, err := s.adminSvc.PullModel(pullCtx, func(file string, written, total int64) {
			item := modelPullProgress{file: file, written: written, total: total}
			if total > 0 && written == total {
				select {
				case progCh <- item:
				case <-pullCtx.Done():
				}
				return
			}
			select {
			case progCh <- item:
			default:
			}
		})
		doneCh <- modelPullDone{res: res, err: err}
	}()

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	lastSent := time.Time{}

	emitProgress := func(p modelPullProgress) bool {
		isComplete := p.total > 0 && p.written == p.total
		now := time.Now()
		if !isComplete && !lastSent.IsZero() && now.Sub(lastSent) < 100*time.Millisecond {
			return true
		}
		lastSent = now
		if err := enc.Encode(map[string]any{
			"type":    "progress",
			"file":    p.file,
			"written": p.written,
			"total":   p.total,
		}); err != nil {
			return false
		}
		_ = rc.Flush()
		return true
	}

	for {
		select {
		case <-s.shutdownCh:
			cancelPull()
			<-doneCh
			return
		case <-r.Context().Done():
			cancelPull()
			<-doneCh
			return
		case p := <-progCh:
			if !emitProgress(p) {
				cancelPull()
				<-doneCh
				return
			}
		case done := <-doneCh:
			for drained := false; !drained; {
				select {
				case p := <-progCh:
					if !emitProgress(p) {
						return
					}
				default:
					drained = true
				}
			}
			if done.err != nil {
				_ = enc.Encode(map[string]any{
					"type":  "error",
					"error": done.err.Error(),
				})
				_ = rc.Flush()
				return
			}
			_ = enc.Encode(map[string]any{
				"type":   "done",
				"status": "ready",
				"model":  done.res.Model.ID,
				"dir":    done.res.Dir,
			})
			_ = rc.Flush()
			return
		}
	}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	snap, err := s.adminSvc.GetConfig()
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleValidateRawConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawYAML string `json:"raw_yaml"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	preview, err := s.adminSvc.ValidateRawYAML(req.RawYAML)
	if err != nil {
		writeAdminError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Patch    admin.SettingsPatch `json:"patch"`
		NoReload bool                `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.UpdateSettings(req.Patch, req.NoReload)
	if err != nil {
		writeConfigSaveError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSaveRawConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawYAML      string `json:"raw_yaml"`
		ExpectedHash string `json:"expected_hash"`
		NoReload     bool   `json:"no_reload"`
	}
	if status, msg := decodeJSONBody(r, &req, false); status != 0 {
		writeErrorJSON(w, status, msg)
		return
	}
	res, err := s.adminSvc.SaveRawYAML(req.RawYAML, req.ExpectedHash, req.NoReload)
	if err != nil {
		writeConfigSaveError(w, s.adminSvc, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// =============================================================================
// Fallback & Static SPA Handlers
// =============================================================================

func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeErrorJSON(w, http.StatusNotFound, "not found")
}

func (s *Server) handleSPAOrStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if isAPIPath(r.URL.Path) {
		writeErrorJSON(w, http.StatusNotFound, "not found")
		return
	}

	cleaned := path.Clean("/" + r.URL.Path)
	relPath := strings.TrimPrefix(cleaned, "/")
	if relPath != "" {
		for _, seg := range strings.Split(relPath, "/") {
			if strings.HasPrefix(seg, ".") {
				http.NotFound(w, r)
				return
			}
		}

		if f, err := s.assets.Open(relPath); err == nil {
			info, statErr := f.Stat()
			if statErr == nil && !info.IsDir() {
				serveFSFile(w, r, info, f)
				_ = f.Close()
				return
			}
			_ = f.Close()
		}

		if strings.HasPrefix(cleaned, "/assets/") || path.Ext(cleaned) != "" {
			http.NotFound(w, r)
			return
		}
	}

	f, err := s.assets.Open("index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	serveFSFile(w, r, info, f)
}

func serveFSFile(w http.ResponseWriter, r *http.Request, info fs.FileInfo, f fs.File) {
	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, info.Name(), info.ModTime(), rs)
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, "failed to read asset", http.StatusInternalServerError)
		return
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), bytes.NewReader(data))
}

// =============================================================================
// JSON & Error Helpers
// =============================================================================

func decodeJSONBody(r *http.Request, dst any, allowEmpty bool) (int, string) {
	if r.Body == nil {
		if allowEmpty {
			return 0, ""
		}
		return http.StatusBadRequest, "invalid request body"
	}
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

func writeConfigSaveError(w http.ResponseWriter, svc *admin.Service, err error) {
	if errors.Is(err, admin.ErrConfigConflict) {
		writeErrorJSON(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, admin.ErrConfigNotFound) {
		writeErrorJSON(w, http.StatusNotFound, err.Error())
		return
	}
	if svc != nil && svc.IsDaemonUnreachable(err) {
		writeErrorJSON(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeErrorJSON(w, http.StatusUnprocessableEntity, err.Error())
}

func writeAdminError(w http.ResponseWriter, svc *admin.Service, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, admin.ErrConfigConflict) {
		writeErrorJSON(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, admin.ErrConfigNotFound) {
		writeErrorJSON(w, http.StatusNotFound, err.Error())
		return
	}
	if !strings.Contains(err.Error(), "(offline fallback:") &&
		svc != nil && svc.IsDaemonUnreachable(err) {
		writeErrorJSON(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		writeErrorJSON(w, http.StatusNotFound, err.Error())
		return
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "already exists"):
		writeErrorJSON(w, http.StatusConflict, err.Error())
	case strings.Contains(msg, "not found"):
		writeErrorJSON(w, http.StatusNotFound, err.Error())
	case strings.Contains(msg, "unavailable"):
		writeErrorJSON(w, http.StatusServiceUnavailable, err.Error())
	case isValidationOrStrictError(err):
		writeErrorJSON(w, http.StatusUnprocessableEntity, err.Error())
	case strings.Contains(msg, "must not be empty"),
		strings.Contains(msg, "is required"),
		strings.Contains(msg, "invalid "),
		strings.Contains(msg, "must be "),
		strings.Contains(msg, "out of range"),
		strings.Contains(msg, "does not match"),
		strings.Contains(msg, "unknown "),
		strings.Contains(msg, "not waivable"),
		strings.Contains(msg, "exceeds 1 mib"),
		strings.Contains(msg, "reserved for internal"),
		strings.Contains(msg, "totp"),
		strings.Contains(msg, "expired"),
		strings.Contains(msg, "cannot remove policy"),
		strings.Contains(msg, "disabled"):
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
	default:
		writeErrorJSON(w, http.StatusInternalServerError, err.Error())
	}
}

func isValidationOrStrictError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "strict_audit_boot") ||
		strings.Contains(msg, "invalid config yaml") ||
		strings.Contains(msg, "parse config yaml") ||
		strings.Contains(msg, "references unknown policy_profile") ||
		strings.Contains(msg, "duplicate client") ||
		strings.Contains(msg, "ui_listen host must be loopback") ||
		strings.Contains(msg, "config validation")
}
