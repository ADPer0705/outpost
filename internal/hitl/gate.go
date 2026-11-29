package hitl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os/exec"
	"sort"
	"sync"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/secrets"
)

type approvalResult struct {
	approved bool
	reason   string
}

type pendingEntry struct {
	view control.PendingApprovalView
	ch   chan approvalResult
}

// Gate implements the Human-In-The-Loop (HITL) "Yield & Resume" circuit
// breaker for [core.ActionSuspend] decisions.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewGate], attached to
// `internal/multiplexer` (`Multiplexer.SetSecurityHooks`), and queried/resolved
// over `internal/control` (`GET /v1/approvals` and
// `POST /v1/approvals/{id}/decide`). Safe for concurrent use across request
// goroutines and control-plane handlers.
type Gate struct {
	getConfig func() *config.Config
	vault     *secrets.Vault
	auditLog  *audit.Logger
	scrubber  func(string) string
	verifier  *ReplayProtectedVerifier
	now       func() time.Time

	mu      sync.Mutex
	pending map[string]*pendingEntry
}

// NewGate constructs a [Gate] using getConfig for live [config.HITLConfig]
// lookups, vault for [VaultTOTPKey] retrieval, auditLog for recording
// `"SUSPEND"` events, and an optional scrubber (such as `dlp.Redactor.RedactText`)
// to redact sensitive arguments before exposing them to operators.
//
// Called by `internal/daemon.New` at startup.
func NewGate(getConfig func() *config.Config, vault *secrets.Vault, auditLog *audit.Logger, scrubber func(string) string) *Gate {
	return &Gate{
		getConfig: getConfig,
		vault:     vault,
		auditLog:  auditLog,
		scrubber:  scrubber,
		verifier:  NewTOTPVerifier(),
		now:       time.Now,
		pending:   make(map[string]*pendingEntry),
	}
}

// SetVault replaces the [secrets.Vault] used to fetch [VaultTOTPKey] during
// [Gate.Decide].
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or `POST /v1/reload`.
func (g *Gate) SetVault(v *secrets.Vault) {
	g.mu.Lock()
	g.vault = v
	g.mu.Unlock()
}

// WaitApproval blocks the calling MCP tool execution goroutine until an
// operator approves or denies via `admin.sock` ([Gate.Decide]),
// `HITLConfig.Timeout` (default `120s`) expires, or ctx cancels.
//
// Implements `multiplexer.ApprovalWaiter` and is called by
// `internal/multiplexer` when `interceptor.Pipeline.RunRequest` returns
// [core.ActionSuspend]. Records a `"SUSPEND"` [audit.Event], optionally sends a
// desktop notification via `notify-send`, and returns [core.ActionAllow] on
// approval or [core.ActionDeny] ([core.ErrCodeHITLRejected]) on rejection,
// timeout, or caller disconnect.
func (g *Gate) WaitApproval(ctx context.Context, call *core.CallContext, reason string, requiresOTP bool) core.Decision {
	cfg := g.getConfig()
	timeout := 120 * time.Second
	if cfg.Security.HITL.Timeout != "" {
		if d, err := time.ParseDuration(cfg.Security.HITL.Timeout); err == nil && d > 0 {
			timeout = d
		}
	}

	rawArgs := string(call.Arguments)
	if g.scrubber != nil && rawArgs != "" {
		rawArgs = g.scrubber(rawArgs)
	}
	if len(rawArgs) > 1024 {
		rawArgs = rawArgs[:1024] + "..."
	}

	now := g.now().UTC()
	id := newApprovalID()
	entry := &pendingEntry{
		view: control.PendingApprovalView{
			ID:           id,
			TraceID:      call.TraceID,
			ClientID:     call.ClientID,
			SessionID:    call.SessionID,
			Upstream:     call.UpstreamName,
			Tool:         call.ToolName,
			RedactedArgs: rawArgs,
			Tier:         string(call.CompiledTier),
			Reason:       reason,
			RequiresOTP:  requiresOTP && cfg.Security.HITL.RequireTOTPForDestructive,
			CreatedAt:    now,
			ExpiresAt:    now.Add(timeout),
		},
		ch: make(chan approvalResult, 1),
	}

	g.mu.Lock()
	g.pending[id] = entry
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.pending, id)
		g.mu.Unlock()
	}()

	if g.auditLog != nil {
		g.auditLog.Record(audit.Event{
			Timestamp: now,
			TraceID:   call.TraceID,
			SpanID:    call.SpanID,
			ClientID:  call.ClientID,
			SessionID: call.SessionID,
			Method:    call.Method,
			Upstream:  call.UpstreamName,
			Tool:      call.ToolName,
			Tier:      string(call.CompiledTier),
			Verdict:   "SUSPEND",
			Reason:    fmt.Sprintf("awaiting HITL approval id=%s: %s", id, reason),
		})
	}

	if cfg.Security.HITL.NotifyDesktop {
		go sendDesktopNotification(entry.view)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-entry.ch:
		if res.approved {
			return core.Decision{Action: core.ActionAllow, Reason: "HITL approved: " + id}
		}
		denyMsg := "HITL rejected"
		if res.reason != "" {
			denyMsg += ": " + res.reason
		}
		return core.Decision{Action: core.ActionDeny, Code: core.ErrCodeHITLRejected, Reason: denyMsg}
	case <-timer.C:
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: fmt.Sprintf("HITL approval %s timed out after %s", id, timeout),
		}
	case <-ctx.Done():
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: "caller disconnected while awaiting HITL approval",
		}
	}
}

// List returns redacted snapshots of all currently suspended tool calls sorted
// oldest-first by creation timestamp.
//
// Called by `internal/daemon` (`Daemon.ListApprovals`) to serve
// `GET /v1/approvals` (`outpost approvals ls`).
func (g *Gate) List() []control.PendingApprovalView {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]control.PendingApprovalView, 0, len(g.pending))
	for _, p := range g.pending {
		out = append(out, p.view)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Decide resolves a pending approval request identified by id, unblocking the
// corresponding [Gate.WaitApproval] goroutine.
//
// Called by `internal/daemon` (`Daemon.DecideApproval`) to serve
// `POST /v1/approvals/{id}/decide` (`outpost approve` and `outpost deny`).
// When approve is true and the suspended request has `RequiresOTP` set, otpCode
// is verified against [VaultTOTPKey] via [ReplayProtectedVerifier.Verify] before
// resolving. Denials (`approve == false`) do not require an OTP code.
func (g *Gate) Decide(id string, approve bool, otpCode, reason string) error {
	g.mu.Lock()
	entry, ok := g.pending[id]
	vault := g.vault
	g.mu.Unlock()
	if !ok {
		return fmt.Errorf("approval %q not found or already resolved", id)
	}

	if approve && entry.view.RequiresOTP {
		if vault == nil {
			return fmt.Errorf("TOTP required for %s but vault is unavailable", id)
		}
		secret, err := vault.Get(VaultTOTPKey)
		if err != nil {
			return fmt.Errorf("TOTP required for %s: secret not initialized (run `outpost totp init`)", id)
		}
		if err := g.verifier.Verify(secret, otpCode, g.now()); err != nil {
			return fmt.Errorf("TOTP verification failed: %w", err)
		}
	}

	select {
	case entry.ch <- approvalResult{approved: approve, reason: reason}:
	default:
		return fmt.Errorf("approval %q already decided", id)
	}
	return nil
}

func sendDesktopNotification(v control.PendingApprovalView) {
	bin, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}
	title := fmt.Sprintf("Outpost HITL: %s__%s", v.Upstream, v.Tool)
	body := fmt.Sprintf("ID: %s\nTier: %s\nReason: %s", v.ID, v.Tier, v.Reason)
	if v.RequiresOTP {
		body += "\nRequires TOTP: outpost approve " + v.ID + " --otp <code>"
	} else {
		body += "\nApprove: outpost approve " + v.ID
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, bin, "-u", "critical", title, body).Run()
}

func newApprovalID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "apr_" + hex.EncodeToString(b)
}
