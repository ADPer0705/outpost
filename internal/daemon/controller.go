package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// Compile-time checks that *Daemon satisfies control interfaces.
var (
	_ control.Controller    = (*Daemon)(nil)
	_ control.TOFUInspector = (*Daemon)(nil)
	_ control.ToolInspector = (*Daemon)(nil)
)

// === Status & Audit ==========================================================

// Status implements [control.Controller] by returning daemon version, PID,
// uptime, listen/socket addresses, and live upstream status snapshots.
func (d *Daemon) Status() control.DaemonStatus {
	if d == nil {
		return control.DaemonStatus{}
	}
	var upstreams []control.UpstreamStatus
	if d.supervisor != nil {
		upstreams = d.supervisor.Snapshot()
	}
	return control.DaemonStatus{
		Version:    d.version,
		PID:        os.Getpid(),
		UptimeSec:  int64(time.Since(d.startTime).Seconds()),
		ListenAddr: d.currentListenAddr(),
		SocketPath: d.socketPath,
		Upstreams:  upstreams,
	}
}

// Upstreams implements [control.Controller] by returning status snapshots for
// all configured upstream MCP servers.
func (d *Daemon) Upstreams() []control.UpstreamStatus {
	if d == nil || d.supervisor == nil {
		return nil
	}
	return d.supervisor.Snapshot()
}

// SubscribeAudit implements [control.Controller] by returning up to lines
// recent buffered audit events, a live stream channel, and an idempotent
// unsubscribe function.
func (d *Daemon) SubscribeAudit(
	lines int,
) ([]audit.Event, <-chan audit.Event, func()) {
	if d == nil || d.auditLog == nil {
		ch := make(chan audit.Event)
		close(ch)
		return nil, ch, func() {}
	}
	return d.auditLog.Subscribe(lines)
}

// === Upstream Lifecycle ======================================================

// StartUpstream implements [control.Controller] by starting the named upstream
// server.
func (d *Daemon) StartUpstream(ctx context.Context, name string) error {
	if d == nil || d.supervisor == nil {
		err := errors.New("supervisor unavailable")
		d.recordAdminAudit("control/upstream/start", name, "", err)
		return err
	}
	err := d.supervisor.StartUpstream(ctx, name)
	d.recordAdminAudit("control/upstream/start", name, "", err)
	return err
}

// StopUpstream implements [control.Controller] by stopping the named upstream
// server.
func (d *Daemon) StopUpstream(name string) error {
	if d == nil || d.supervisor == nil {
		err := errors.New("supervisor unavailable")
		d.recordAdminAudit("control/upstream/stop", name, "", err)
		return err
	}
	err := d.supervisor.StopUpstream(name)
	d.recordAdminAudit("control/upstream/stop", name, "", err)
	return err
}

// RestartUpstream implements [control.Controller] by stopping and restarting
// the named upstream server.
func (d *Daemon) RestartUpstream(ctx context.Context, name string) error {
	if d == nil || d.supervisor == nil {
		err := errors.New("supervisor unavailable")
		d.recordAdminAudit("control/upstream/restart", name, "", err)
		return err
	}
	err := d.supervisor.RestartUpstream(ctx, name)
	d.recordAdminAudit("control/upstream/restart", name, "", err)
	return err
}

// === TOFU Governance =========================================================

// ListTOFU implements [control.Controller] by returning all recorded TOFU tool
// pins, or nil when TOFU is disabled.
func (d *Daemon) ListTOFU() []control.TOFUPin {
	if d == nil || d.tofuStore == nil {
		return nil
	}
	recs := d.tofuStore.List()
	out := make([]control.TOFUPin, 0, len(recs))
	for _, r := range recs {
		pin := control.TOFUPin{
			Upstream:         r.Upstream,
			Tool:             r.Tool,
			Status:           r.Status,
			CanonicalHash:    r.CanonicalHash,
			PendingHash:      r.PendingHash,
			Tier:             string(r.Tier),
			ExfilSink:        r.ExfilSink,
			LyingHint:        r.LyingHint,
			QuarantineReason: r.QuarantineReason,
		}
		if !r.FirstSeen.IsZero() {
			fs := r.FirstSeen
			pin.FirstSeen = &fs
		}
		if !r.UpdatedAt.IsZero() {
			ua := r.UpdatedAt
			pin.UpdatedAt = &ua
		}
		if d.discGuard != nil {
			if m, ok := d.discGuard.LookupManifest(r.Upstream, r.Tool); ok {
				pin.CompilerReasons = slices.Clone(m.Reasons)
				pin.DeclaredReadOnly = m.DeclaredReadOnly
				pin.DeclaredDestructive = m.DeclaredDestructive
			}
		}
		out = append(out, pin)
	}
	return out
}

// TOFUTampered implements [control.TOFUInspector] by reporting whether the
// backing TOFU store detected disk tampering.
func (d *Daemon) TOFUTampered() bool {
	return d != nil && d.tofuStore != nil && d.tofuStore.IsTampered()
}

// ListTools implements [control.ToolInspector] by returning all cached compiled
// tool manifests from discovery, or nil when unavailable.
func (d *Daemon) ListTools() []compiler.ToolManifest {
	if d == nil || d.discGuard == nil {
		return nil
	}
	return d.discGuard.ListManifests()
}

// ApproveTOFU implements [control.Controller] by approving a quarantined TOFU
// pin identified by `<upstream>__<tool>`.
func (d *Daemon) ApproveTOFU(qualifiedTool string) error {
	if d == nil || d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Approve(qualifiedTool)
	up, tool, _ := strings.Cut(qualifiedTool, "__")
	d.recordAdminAudit("control/tofu/trust", up, tool, err)
	return err
}

// RevokeTOFU implements [control.Controller] by quarantining a TOFU pin
// identified by `<upstream>__<tool>`.
func (d *Daemon) RevokeTOFU(qualifiedTool string) error {
	if d == nil || d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Revoke(qualifiedTool)
	up, tool, _ := strings.Cut(qualifiedTool, "__")
	d.recordAdminAudit("control/tofu/revoke", up, tool, err)
	return err
}

// ResetTOFU implements [control.Controller] by clearing recorded TOFU pins for
// upstream (or all upstreams if upstream is empty).
func (d *Daemon) ResetTOFU(upstream string) error {
	if d == nil || d.tofuStore == nil {
		return errors.New("TOFU store is disabled")
	}
	err := d.tofuStore.Reset(upstream)
	d.recordAdminAudit("control/tofu/reset", upstream, "", err)
	return err
}

// === HITL Approvals ==========================================================

// ListApprovals implements [control.Controller] by returning currently
// suspended HITL approval requests.
func (d *Daemon) ListApprovals() []control.PendingApprovalView {
	if d == nil || d.hitlGate == nil {
		return nil
	}
	return d.hitlGate.List()
}

// DecideApproval implements [control.Controller] by resolving a pending HITL
// request by ID, validating otp when destructive-action TOTP is required.
func (d *Daemon) DecideApproval(
	id string,
	approve bool,
	otp, reason string,
) error {
	if d == nil || d.hitlGate == nil {
		return errors.New("HITL gate unavailable")
	}
	return d.hitlGate.Decide(id, approve, otp, reason)
}

// === Sessions ================================================================

// ListSessions implements [control.Controller] by returning snapshots of all
// active MCP client sessions and their risk/IFC state.
func (d *Daemon) ListSessions() []control.SessionView {
	if d == nil || d.sessionMgr == nil {
		return nil
	}
	snaps := d.sessionMgr.List()
	out := make([]control.SessionView, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, control.SessionView{
			SessionKey:             s.SessionKey,
			ClientID:               s.ClientID,
			SessionID:              s.SessionID,
			RiskScore:              s.RiskScore,
			State:                  string(s.State),
			UntrustedInputIngested: s.UntrustedInputIngested,
			MaxSensitivityRead:     string(s.MaxSensitivityRead),
			PostUntrustedSinkCalls: s.PostUntrustedSinkCalls,
			LastActivity:           s.LastActivity,
		})
	}
	return out
}

// ResetSession implements [control.Controller] by clearing risk and paired
// taint state for the matching session ID or session key.
func (d *Daemon) ResetSession(id string) error {
	if d == nil || d.sessionMgr == nil {
		return errors.New("session manager unavailable")
	}
	if !d.sessionMgr.Reset(id) {
		err := fmt.Errorf("session %q not found", id)
		d.recordAdminAudit("control/session/reset", "", id, err)
		return err
	}
	d.recordAdminAudit("control/session/reset", "", id, nil)
	return nil
}

// === Configuration Reload ====================================================

// Reload implements [control.Controller] by reloading `outpost.yaml`
// (enforcing `security.strict_audit_boot` when enabled) and the secrets vault,
// applying updates atomically under a reload lock to [dlp.Redactor],
// [hitl.Gate], [broker.Manager], [discovery.Guard] (`InvalidateAll`), active
// policy/ingress config, and [supervisor.Supervisor], while preserving active
// `server.listen` and `server.admin_socket` addresses (emitting a stderr
// warning if changed) and recording an admin audit event for both successes and
// failures.
func (d *Daemon) Reload() (retErr error) {
	if d == nil {
		return errors.New("daemon unavailable")
	}
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	defer func() {
		d.recordAdminAudit("control/reload", "", "", retErr)
	}()

	cfg, err := config.Load(d.configPath)
	if err != nil {
		return err
	}
	if err := checkStrictAuditBoot(cfg); err != nil {
		return err
	}

	curListen := d.currentListenAddr()
	newListen := strings.TrimSpace(cfg.Server.Listen)
	if curListen != "" {
		if newListen != "" &&
			newListen != curListen &&
			newListen != d.configuredListen {
			d.emitStderr(
				"reload warning: server.listen change (%q -> %q) requires "+
					"daemon restart; keeping %q\n",
				curListen,
				cfg.Server.Listen,
				curListen,
			)
		}
		cfg.Server.Listen = curListen
	}
	newSock := config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket))
	if d.socketPath != "" && newSock != "" && newSock != d.socketPath {
		d.emitStderr(
			"reload warning: server.admin_socket change requires daemon "+
				"restart; keeping %q\n",
			d.socketPath,
		)
		cfg.Server.AdminSocket = d.socketPath
	}
	d.preserveUIListenOnReload(cfg)

	vault, err := secrets.OpenVault(
		config.ExpandPath(cfg.Secrets.MasterKeyPath),
		config.ExpandPath(cfg.Secrets.VaultPath),
	)
	if err != nil {
		return err
	}

	if d.dlpRedactor != nil {
		if err := d.dlpRedactor.ReloadFromVault(vault); err != nil {
			return fmt.Errorf("reload dlp vault matcher: %w", err)
		}
	}
	if d.hitlGate != nil {
		d.hitlGate.SetVault(vault)
	}
	if d.brokerMgr != nil {
		d.brokerMgr.SetVault(vault)
	}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()

	if d.discGuard != nil {
		d.discGuard.InvalidateAll()
	}

	if d.supervisor != nil {
		d.supervisor.Reload(cfg, vault)
	}
	return nil
}

// === Helpers =================================================================

// recordAdminAudit emits a structured operator control-plane audit event with
// DLP reason scrubbing applied when errors are recorded.
func (d *Daemon) recordAdminAudit(method, upstream, tool string, err error) {
	if d == nil || d.auditLog == nil {
		return
	}
	verdict := "ALLOW"
	reason := ""
	if err != nil {
		verdict = "ERROR"
		reason = err.Error()
		if d.dlpRedactor != nil {
			reason = d.dlpRedactor.RedactText(reason)
		}
	}
	d.auditLog.Record(audit.Event{
		Timestamp: time.Now().UTC(),
		TraceID:   "admin",
		ClientID:  "operator",
		Method:    method,
		Upstream:  upstream,
		Tool:      tool,
		Verdict:   verdict,
		Reason:    reason,
	})
}
