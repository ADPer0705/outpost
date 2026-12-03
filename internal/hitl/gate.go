package hitl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/sanitizer"
	"github.com/ADPer0705/outpost/internal/secrets"
)

const (
	defaultHITLTimeout   = 120 * time.Second
	maxPendingApprovals  = 256
	maxRedactedArgsBytes = 1024
)

type approvalResult struct {
	approved bool
	reason   string
}

type pendingEntry struct {
	view     control.PendingApprovalView
	ch       chan approvalResult
	resolved bool
}

// Gate implements the Human-In-The-Loop (HITL) "Yield & Resume" circuit
// breaker for [core.ActionSuspend] decisions.
//
// Constructed by `internal/daemon` (`daemon.New`) via [NewGate], attached to
// `internal/multiplexer` (`Multiplexer.SetSecurityHooks`), and queried/resolved
// over `internal/control` (`GET /v1/approvals` and
// `POST /v1/approvals/{id}/decide`). Safe for concurrent use and nil-receiver /
// zero-value safe.
type Gate struct {
	getConfig func() *config.Config
	vault     *secrets.Vault
	auditLog  *audit.Logger
	scrubber  func(string) string
	verifier  *ReplayProtectedVerifier
	now       func() time.Time
	notifyFn  func(control.PendingApprovalView)

	mu      sync.Mutex
	pending map[string]*pendingEntry
}

// NewGate constructs a [Gate] using getConfig for live [config.HITLConfig]
// lookups, vault for [VaultTOTPKey] retrieval, auditLog for recording
// `"SUSPEND"` events, and an optional scrubber (such as `dlp.Redactor.RedactText`)
// to redact sensitive arguments and suspension reasons before exposing them to
// operators.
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
		notifyFn:  sendDesktopNotification,
		pending:   make(map[string]*pendingEntry),
	}
}

func (g *Gate) nowFn() time.Time {
	if g != nil && g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *Gate) configOrDefault() *config.Config {
	if g != nil && g.getConfig != nil {
		if cfg := g.getConfig(); cfg != nil {
			return cfg
		}
	}
	return &config.Config{}
}

func (g *Gate) verifierLocked() *ReplayProtectedVerifier {
	if g.verifier == nil {
		g.verifier = NewTOTPVerifier()
	}
	return g.verifier
}

// SetVault replaces the [secrets.Vault] used to fetch [VaultTOTPKey] during
// [Gate.Decide]. Nil-receiver safe.
//
// Called by `internal/daemon` (`Daemon.Reload`) on `SIGHUP` or `POST /v1/reload`.
func (g *Gate) SetVault(v *secrets.Vault) {
	if g == nil {
		return
	}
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
// [core.ActionSuspend]. It scrubs both arguments and reason when a scrubber is
// configured, truncates arguments on a UTF-8 boundary (1024 bytes), caps
// concurrent pending requests at 256 (failing closed), records a `"SUSPEND"`
// [audit.Event], optionally sends a desktop notification via `notify-send`,
// and synchronizes resolution with [Gate.Decide] under `g.mu` so concurrent
// decisions and timeouts never disagree.
func (g *Gate) WaitApproval(ctx context.Context, call *core.CallContext, reason string, requiresOTP bool) core.Decision {
	if g == nil {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: "HITL gate unavailable",
		}
	}
	if call == nil {
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: "HITL approval rejected: missing call context",
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := g.configOrDefault()
	timeout := defaultHITLTimeout
	if cfg.Security.HITL.Timeout != "" {
		if d, err := time.ParseDuration(cfg.Security.HITL.Timeout); err == nil && d > 0 {
			timeout = d
		}
	}

	rawArgs := string(call.Arguments)
	scrubbedReason := reason
	if g.scrubber != nil {
		if rawArgs != "" {
			rawArgs = g.scrubber(rawArgs)
		}
		if scrubbedReason != "" {
			scrubbedReason = g.scrubber(scrubbedReason)
		}
	}
	if rawArgs != "" {
		rawArgs, _, _ = sanitizer.SanitizeText(rawArgs)
	}
	if scrubbedReason != "" {
		scrubbedReason, _, _ = sanitizer.SanitizeText(scrubbedReason)
	}
	rawArgs = truncateUTF8(rawArgs, maxRedactedArgsBytes)

	now := g.nowFn().UTC()
	var id string
	var entry *pendingEntry

	g.mu.Lock()
	if g.pending == nil {
		g.pending = make(map[string]*pendingEntry)
	}
	if len(g.pending) >= maxPendingApprovals {
		g.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: "too many pending HITL approvals",
		}
	}
	for {
		id = newApprovalID()
		if _, exists := g.pending[id]; !exists {
			break
		}
	}
	entry = &pendingEntry{
		view: control.PendingApprovalView{
			ID:           id,
			TraceID:      call.TraceID,
			ClientID:     call.ClientID,
			SessionID:    call.SessionID,
			Upstream:     call.UpstreamName,
			Tool:         call.ToolName,
			RedactedArgs: rawArgs,
			Tier:         string(call.CompiledTier),
			Reason:       scrubbedReason,
			RequiresOTP:  requiresOTP && cfg.Security.HITL.RequireTOTPForDestructive,
			CreatedAt:    now,
			ExpiresAt:    now.Add(timeout),
		},
		ch: make(chan approvalResult, 1),
	}
	g.pending[id] = entry
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		if !entry.resolved {
			entry.resolved = true
			delete(g.pending, id)
		}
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
			Reason:    fmt.Sprintf("awaiting HITL approval id=%s: %s", id, scrubbedReason),
		})
	}

	if cfg.Security.HITL.NotifyDesktop {
		notify := g.notifyFn
		if notify == nil {
			notify = sendDesktopNotification
		}
		go notify(entry.view)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-entry.ch:
		return decisionFromResult(id, res)
	case <-timer.C:
		g.mu.Lock()
		if entry.resolved {
			g.mu.Unlock()
			res := <-entry.ch
			return decisionFromResult(id, res)
		}
		entry.resolved = true
		delete(g.pending, id)
		g.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: fmt.Sprintf("HITL approval %s timed out after %s", id, timeout),
		}
	case <-ctx.Done():
		g.mu.Lock()
		if entry.resolved {
			g.mu.Unlock()
			res := <-entry.ch
			return decisionFromResult(id, res)
		}
		entry.resolved = true
		delete(g.pending, id)
		g.mu.Unlock()
		return core.Decision{
			Action: core.ActionDeny,
			Code:   core.ErrCodeHITLRejected,
			Reason: "caller disconnected while awaiting HITL approval",
		}
	}
}

func decisionFromResult(id string, res approvalResult) core.Decision {
	if res.approved {
		return core.Decision{Action: core.ActionAllow, Reason: "HITL approved: " + id}
	}
	denyMsg := "HITL rejected"
	if res.reason != "" {
		denyMsg += ": " + res.reason
	}
	return core.Decision{Action: core.ActionDeny, Code: core.ErrCodeHITLRejected, Reason: denyMsg}
}

// List returns redacted snapshots of all currently suspended tool calls sorted
// oldest-first by creation timestamp (with approval ID as a deterministic
// tie-breaker). Nil-receiver safe.
//
// Called by `internal/daemon` (`Daemon.ListApprovals`) to serve
// `GET /v1/approvals` (`outpost approvals ls`).
func (g *Gate) List() []control.PendingApprovalView {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]control.PendingApprovalView, 0, len(g.pending))
	for _, p := range g.pending {
		if !p.resolved {
			out = append(out, p.view)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Decide resolves a pending approval request identified by id, unblocking the
// corresponding [Gate.WaitApproval] goroutine atomically under `g.mu` so a
// timed-out or cancelled request is never reported as resolved.
//
// Called by `internal/daemon` (`Daemon.DecideApproval`) to serve
// `POST /v1/approvals/{id}/decide` (`outpost approve` and `outpost deny`).
// When approve is true and the suspended request has `RequiresOTP` set, otpCode
// is verified against [VaultTOTPKey] via [ReplayProtectedVerifier.Verify] before
// resolving. Denials (`approve == false`) do not require an OTP code.
func (g *Gate) Decide(id string, approve bool, otpCode, reason string) error {
	if g == nil {
		return errors.New("HITL gate unavailable")
	}

	now := g.nowFn()
	g.mu.Lock()
	entry, ok := g.pending[id]
	if !ok || entry.resolved {
		g.mu.Unlock()
		return fmt.Errorf("approval %q not found or already resolved", id)
	}
	if !entry.view.ExpiresAt.IsZero() && now.After(entry.view.ExpiresAt) {
		entry.resolved = true
		delete(g.pending, id)
		g.mu.Unlock()
		return fmt.Errorf("approval %q has expired", id)
	}
	vault := g.vault
	requiresOTP := entry.view.RequiresOTP
	verifier := g.verifierLocked()
	g.mu.Unlock()

	if approve && requiresOTP {
		if vault == nil {
			return fmt.Errorf("TOTP required for %s but vault is unavailable", id)
		}
		secret, err := vault.Get(VaultTOTPKey)
		if err != nil {
			return fmt.Errorf("TOTP required for %s: secret not initialized (run `outpost totp init`)", id)
		}
		if err := verifier.Verify(secret, otpCode, g.nowFn()); err != nil {
			return fmt.Errorf("TOTP verification failed: %w", err)
		}
	}

	g.mu.Lock()
	cur, ok := g.pending[id]
	if !ok || cur != entry || entry.resolved {
		g.mu.Unlock()
		return fmt.Errorf("approval %q not found or already resolved", id)
	}
	view := entry.view
	auditLog := g.auditLog
	scrubber := g.scrubber
	entry.resolved = true
	delete(g.pending, id)
	entry.ch <- approvalResult{approved: approve, reason: reason}
	g.mu.Unlock()

	if auditLog != nil {
		scrubbed := reason
		if scrubber != nil && scrubbed != "" {
			scrubbed = scrubber(scrubbed)
		}
		if scrubbed != "" {
			scrubbed, _, _ = sanitizer.SanitizeText(scrubbed)
		}
		method := "control/hitl/deny"
		verdict := "DENY"
		auditReason := fmt.Sprintf("operator denied approval id=%s", id)
		if approve {
			method = "control/hitl/approve"
			verdict = "ALLOW"
			auditReason = fmt.Sprintf("operator approved approval id=%s", id)
		}
		if scrubbed != "" {
			auditReason += ": " + scrubbed
		}
		auditLog.Record(audit.Event{
			Timestamp: g.nowFn().UTC(),
			TraceID:   "admin",
			ClientID:  view.ClientID,
			SessionID: view.SessionID,
			Method:    method,
			Upstream:  view.Upstream,
			Tool:      view.Tool,
			Tier:      view.Tier,
			Verdict:   verdict,
			Reason:    auditReason,
		})
	}
	return nil
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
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
	_ = exec.CommandContext(ctx, bin, "-u", "critical", "--", title, body).Run()
}

func newApprovalID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "apr_" + hex.EncodeToString(b)
}
