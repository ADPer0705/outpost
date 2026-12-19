package admin

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/compiler"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/ADPer0705/outpost/internal/tofu"
)

const (
	auditScannerInitBuf = 64 * 1024
	auditScannerMaxLine = 4 * 1024 * 1024
)

// =============================================================================
// Runtime Types
// =============================================================================

// TOTPProvisionResult describes a newly generated TOTP second-factor secret.
type TOTPProvisionResult struct {
	Status     string `json:"status"`
	Account    string `json:"account"`
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Reloaded   bool   `json:"reloaded"`
}

// TOFUListResult returns recorded TOFU pins alongside tamper and liveness flags.
type TOFUListResult struct {
	Pins     []control.TOFUPin `json:"pins"`
	Tampered bool              `json:"tampered"`
	Live     bool              `json:"live"`
}

// AuditVerifyResult describes the cryptographic chain verification outcome.
type AuditVerifyResult struct {
	Valid          bool   `json:"valid"`
	Empty          bool   `json:"empty"`
	VerifiedEvents uint64 `json:"verified_events"`
	File           string `json:"file"`
	PublicKeyPath  string `json:"public_key_path,omitempty"`
	Error          string `json:"error,omitempty"`
}

// AuditStats summarizes verdict counts, mutations, median latency, and recent
// audit events from the live daemon ring buffer or offline audit log tail.
type AuditStats struct {
	TotalEvents     int           `json:"total_events"`
	AllowCount      int           `json:"allow_count"`
	DenyCount       int           `json:"deny_count"`
	SuspendCount    int           `json:"suspend_count"`
	ErrorCount      int           `json:"error_count"`
	MutatedCount    int           `json:"mutated_count"`
	MedianLatencyMs int64         `json:"median_latency_ms"`
	RecentEvents    []audit.Event `json:"recent_events"`
}

// OverviewResult aggregates config initialization/validation status, live
// daemon telemetry, approvals, upstreams, sessions, and audit statistics.
type OverviewResult struct {
	Initialized      bool                          `json:"initialized"`
	ConfigPath       string                        `json:"config_path"`
	ConfigError      string                        `json:"config_error,omitempty"`
	DaemonOnline     bool                          `json:"daemon_online"`
	Version          string                        `json:"version,omitempty"`
	PID              int                           `json:"pid,omitempty"`
	UptimeSec        int64                         `json:"uptime_sec,omitempty"`
	ListenAddr       string                        `json:"listen_addr,omitempty"`
	SocketPath       string                        `json:"socket_path,omitempty"`
	PendingApprovals int                           `json:"pending_approvals"`
	Approvals        []control.PendingApprovalView `json:"approvals"`
	UpstreamsHealthy int                           `json:"upstreams_healthy"`
	UpstreamsTotal   int                           `json:"upstreams_total"`
	Upstreams        []UpstreamView                `json:"upstreams"`
	Sessions         []control.SessionView         `json:"sessions"`
	AuditStats       AuditStats                    `json:"audit_stats"`
	TOFUTampered     bool                          `json:"tofu_tampered"`
	StrictAuditBoot  bool                          `json:"strict_audit_boot"`
}

// =============================================================================
// Status, Approvals & TOTP
// =============================================================================

// Status queries the running daemon's DaemonStatus over the control socket.
func (s *Service) Status() (*control.DaemonStatus, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	st, err := client.Status()
	if err != nil {
		return nil, err
	}
	if st.Upstreams == nil {
		st.Upstreams = []control.UpstreamStatus{}
	}
	return st, nil
}

// ListApprovals fetches pending HITL approvals from the running daemon,
// returning daemonOnline=false when unreachable (unless ExplicitSocket is set).
func (s *Service) ListApprovals() ([]control.PendingApprovalView, bool, error) {
	if s == nil {
		return nil, false, errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return nil, false, err
	}
	defer client.Close()

	list, err := client.ListApprovals()
	if err != nil {
		if !s.ExplicitSocket && s.IsDaemonUnreachable(err) {
			return []control.PendingApprovalView{}, false, nil
		}
		return nil, false, err
	}
	if list == nil {
		list = []control.PendingApprovalView{}
	}
	return list, true, nil
}

// DecideApproval approves or denies a pending HITL request on the daemon.
func (s *Service) DecideApproval(id string, approve bool, otp, reason string) error {
	if s == nil {
		return errors.New("admin service is nil")
	}
	approvalID := strings.TrimSpace(id)
	if approvalID == "" {
		return errors.New("approval id must not be empty")
	}
	client, err := s.ControlClient()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.DecideApproval(approvalID, approve, strings.TrimSpace(otp), strings.TrimSpace(reason))
}

// TOTPStatus reports whether hitl.VaultTOTPKey is stored in the configured vault.
func (s *Service) TOTPStatus() (bool, error) {
	vault, _, err := s.OpenVault()
	if err != nil {
		return false, err
	}
	keys, err := vault.List()
	if err != nil {
		return false, err
	}
	return slices.Contains(keys, hitl.VaultTOTPKey), nil
}

// InitTOTP generates and persists a new RFC 6238 TOTP secret in the vault.
// Empty/whitespace account labels are rejected; callers should supply "admin"
// when the field/flag was omitted.
func (s *Service) InitTOTP(account string, force, noReload bool) (*TOTPProvisionResult, error) {
	acct := strings.TrimSpace(account)
	if acct == "" {
		return nil, errors.New("account label must not be empty")
	}
	vault, _, err := s.OpenVault()
	if err != nil {
		return nil, err
	}
	keys, err := vault.List()
	if err != nil {
		return nil, err
	}
	if !force && slices.Contains(keys, hitl.VaultTOTPKey) {
		return nil, fmt.Errorf(
			"TOTP secret already exists in vault under %s (use --force to overwrite)",
			hitl.VaultTOTPKey,
		)
	}
	secret, err := hitl.GenerateTOTPSecret()
	if err != nil {
		return nil, err
	}
	if err := vault.Set(hitl.VaultTOTPKey, secret); err != nil {
		return nil, err
	}

	reloaded := false
	if !noReload {
		var reloadErr error
		reloaded, reloadErr = s.TryReloadDaemon()
		if reloadErr != nil {
			return nil, fmt.Errorf("TOTP secret stored, but live reload failed: %w", reloadErr)
		}
	}

	uri := hitl.FormatOTPAuthURI(secret, acct)
	return &TOTPProvisionResult{
		Status:     "initialized",
		Account:    acct,
		Secret:     secret,
		OTPAuthURI: uri,
		Reloaded:   reloaded,
	}, nil
}

// =============================================================================
// Sessions
// =============================================================================

// ListSessions fetches active sessions sorted deterministically by
// (SessionID, ClientID, SessionKey).
func (s *Service) ListSessions() ([]control.SessionView, bool, error) {
	if s == nil {
		return nil, false, errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return nil, false, err
	}
	defer client.Close()

	list, err := client.ListSessions()
	if err != nil {
		if !s.ExplicitSocket && s.IsDaemonUnreachable(err) {
			return []control.SessionView{}, false, nil
		}
		return nil, false, err
	}
	if list == nil {
		list = []control.SessionView{}
	}
	sortSessionViews(list)
	return list, true, nil
}

// ResetSession clears risk score, quarantine, and taint state for session id.
func (s *Service) ResetSession(id string) error {
	if s == nil {
		return errors.New("admin service is nil")
	}
	sessionID := strings.TrimSpace(id)
	if sessionID == "" {
		return errors.New("session id must not be empty")
	}
	client, err := s.ControlClient()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.ResetSession(sessionID)
}

// =============================================================================
// TOFU & Compiled Tools
// =============================================================================

// ListTOFU queries the live daemon for TOFU pins and tamper status, falling back
// to the on-disk TOFU store when the daemon is unreachable.
func (s *Service) ListTOFU() (*TOFUListResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return nil, err
	}
	defer client.Close()

	pins, tampered, err := client.ListTOFUWithStatus()
	if err == nil {
		if pins == nil {
			pins = []control.TOFUPin{}
		}
		sortTOFUPins(pins)
		return &TOFUListResult{
			Pins:     pins,
			Tampered: tampered,
			Live:     true,
		}, nil
	}
	if s.ExplicitSocket || !s.IsDaemonUnreachable(err) {
		return nil, err
	}

	st, sErr := s.OpenOfflineTOFUStore()
	if sErr != nil {
		return nil, fmt.Errorf("%w (offline fallback: %w)", err, sErr)
	}
	records := st.List()
	offlinePins := make([]control.TOFUPin, 0, len(records))
	for _, r := range records {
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
		offlinePins = append(offlinePins, pin)
	}
	sortTOFUPins(offlinePins)
	return &TOFUListResult{
		Pins:     offlinePins,
		Tampered: st.IsTampered(),
		Live:     false,
	}, nil
}

// ApproveTOFU approves a quarantined tool pin (<upstream>__<tool>), falling
// back to the on-disk store when the daemon is unreachable.
func (s *Service) ApproveTOFU(qualifiedTool string) error {
	toolID := strings.TrimSpace(qualifiedTool)
	if toolID == "" {
		return errors.New("tool identifier must not be empty")
	}
	return s.runTOFUWithFallback(
		func(client *control.Client) error { return client.ApproveTOFU(toolID) },
		func(st *tofu.Store) error { return st.Approve(toolID) },
	)
}

// RevokeTOFU quarantines a pinned tool (<upstream>__<tool>), falling back to
// the on-disk store when the daemon is unreachable.
func (s *Service) RevokeTOFU(qualifiedTool string) error {
	toolID := strings.TrimSpace(qualifiedTool)
	if toolID == "" {
		return errors.New("tool identifier must not be empty")
	}
	return s.runTOFUWithFallback(
		func(client *control.Client) error { return client.RevokeTOFU(toolID) },
		func(st *tofu.Store) error { return st.Revoke(toolID) },
	)
}

// ResetTOFU clears TOFU pins for upstream (or all pins when upstream is empty),
// falling back to the on-disk store when the daemon is unreachable.
func (s *Service) ResetTOFU(upstream string) error {
	return s.runTOFUWithFallback(
		func(client *control.Client) error { return client.ResetTOFU(upstream) },
		func(st *tofu.Store) error { return st.Reset(upstream) },
	)
}

// ListTools fetches cached compiled tool manifests from the running daemon.
func (s *Service) ListTools() ([]compiler.ToolManifest, bool, error) {
	if s == nil {
		return nil, false, errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return nil, false, err
	}
	defer client.Close()

	tools, err := client.ListTools()
	if err != nil {
		if !s.ExplicitSocket && s.IsDaemonUnreachable(err) {
			return []compiler.ToolManifest{}, false, nil
		}
		return nil, false, err
	}
	if tools == nil {
		tools = []compiler.ToolManifest{}
	}
	return tools, true, nil
}

// OpenOfflineTOFUStore opens the on-disk HMAC-authenticated tofu.Store directly
// from ConfigPath using the HKDF-derived subkey from the configured vault.
func (s *Service) OpenOfflineTOFUStore() (*tofu.Store, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	if !config.BoolVal(cfg.Security.TOFU.Enabled, true) {
		return nil, errors.New("TOFU store is disabled")
	}

	storePath := config.ExpandPath(strings.TrimSpace(cfg.Security.TOFU.StorePath))
	auditLog := config.ExpandPath(strings.TrimSpace(cfg.Observability.AuditLog))
	if storePath == "" && auditLog != "" {
		storePath = filepath.Join(filepath.Dir(auditLog), "tofu.json")
	}
	if storePath == "" {
		return nil, errors.New(
			"TOFU store path is not configured " +
				"(set security.tofu.store_path or observability.audit_log)",
		)
	}

	vault, err := secrets.OpenVault(
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath)),
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath)),
	)
	if err != nil {
		return nil, err
	}
	hmacKey, err := vault.DeriveSubkey("outpost-tofu-hmac-v2", 32)
	if err != nil {
		return nil, err
	}
	return tofu.OpenStore(storePath, hmacKey, cfg.Security.TOFU.PinNewAsQuarantined)
}

// RunTOFUWithFallback attempts liveFn over the daemon control socket and
// falls back to OpenOfflineTOFUStore when ExplicitSocket is false and the daemon
// is unreachable.
func (s *Service) RunTOFUWithFallback(
	liveFn func(*control.Client) error,
	offlineFn func(*tofu.Store) error,
) error {
	return s.runTOFUWithFallback(liveFn, offlineFn)
}

func (s *Service) runTOFUWithFallback(
	liveFn func(*control.Client) error,
	offlineFn func(*tofu.Store) error,
) error {
	if s == nil {
		return errors.New("admin service is nil")
	}
	client, err := s.ControlClient()
	if err != nil {
		return err
	}
	defer client.Close()

	err = liveFn(client)
	if err == nil {
		return nil
	}
	if s.ExplicitSocket || !s.IsDaemonUnreachable(err) {
		return err
	}
	st, sErr := s.OpenOfflineTOFUStore()
	if sErr != nil {
		return fmt.Errorf("%w (offline fallback: %w)", err, sErr)
	}
	return offlineFn(st)
}

// =============================================================================
// Audit & Overview
// =============================================================================

// TailAuditFile reads up to lines trailing audit.Event records from the
// configured observability.audit_log file. Missing files return an empty slice.
func (s *Service) TailAuditFile(lines int) ([]audit.Event, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	if lines <= 0 {
		return []audit.Event{}, nil
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		return nil, err
	}
	logPath := config.ExpandPath(strings.TrimSpace(cfg.Observability.AuditLog))
	if logPath == "" {
		return []audit.Event{}, nil
	}
	f, err := os.Open(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return []audit.Event{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, auditScannerInitBuf), auditScannerMaxLine)

	ring := make([]audit.Event, 0, min(lines, 1024))
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			continue
		}
		if len(ring) < lines {
			ring = append(ring, ev)
		} else {
			copy(ring, ring[1:])
			ring[len(ring)-1] = ev
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log: %w", err)
	}
	return ring, nil
}

// ResolveAuditVerifyPaths determines the audit log and Ed25519 public key
// paths from explicit logFile/pubFile or s.ConfigPath.
func (s *Service) ResolveAuditVerifyPaths(logFile, pubFile string) (string, string, error) {
	if s == nil {
		return "", "", errors.New("admin service is nil")
	}
	resolvedLog := config.ExpandPath(strings.TrimSpace(logFile))
	resolvedPub := config.ExpandPath(strings.TrimSpace(pubFile))

	if resolvedLog == "" || resolvedPub == "" {
		cfg, err := config.Load(s.ConfigPath)
		if err != nil {
			return "", "", err
		}
		if resolvedLog == "" {
			resolvedLog = config.ExpandPath(strings.TrimSpace(cfg.Observability.AuditLog))
		}
		if resolvedPub == "" {
			pubCfg := strings.TrimSpace(cfg.Security.AuditSign.PublicKeyPath)
			resolvedPub = config.ExpandPath(pubCfg)
			masterKey := config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath))
			if resolvedPub == "" && masterKey != "" {
				resolvedPub = filepath.Join(filepath.Dir(masterKey), "audit.pub")
			}
		}
	}

	if resolvedLog == "" {
		return "", "", errors.New(
			"audit log path not configured (pass --file or set observability.audit_log)",
		)
	}
	if resolvedPub == "" {
		return "", "", errors.New(
			"audit public key path not configured " +
				"(pass --pub or set security.audit_sign.public_key_path)",
		)
	}
	return resolvedLog, resolvedPub, nil
}

// VerifyAuditChain resolves logFile and pubFile (falling back to ConfigPath)
// and verifies the Ed25519 signature and hash chain via audit.VerifyChain.
func (s *Service) VerifyAuditChain(logFile, pubFile string) (*AuditVerifyResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	resolvedLog, resolvedPub, err := s.ResolveAuditVerifyPaths(logFile, pubFile)
	if err != nil {
		return nil, err
	}

	pub, err := audit.LoadPublicKey(resolvedPub)
	if err != nil {
		return nil, err
	}
	count, vErr := audit.VerifyChain(resolvedLog, pub)
	if vErr != nil {
		return &AuditVerifyResult{
			Valid:          false,
			Empty:          false,
			VerifiedEvents: count,
			File:           resolvedLog,
			PublicKeyPath:  resolvedPub,
			Error:          vErr.Error(),
		}, nil
	}
	return &AuditVerifyResult{
		Valid:          true,
		Empty:          count == 0,
		VerifiedEvents: count,
		File:           resolvedLog,
		PublicKeyPath:  resolvedPub,
	}, nil
}

// Overview collects config initialization/validation status, live daemon
// status (when reachable), approvals, upstreams, sessions, TOFU tamper status,
// and real audit statistics. If outpost.yaml exists on disk but fails
// config.Load, Overview returns Initialized: true with ConfigError populated
// rather than failing.
func (s *Service) Overview(ctx context.Context) (*OverviewResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	expandedPath := s.ExpandedConfigPath()
	res := &OverviewResult{
		ConfigPath: expandedPath,
		Approvals:  []control.PendingApprovalView{},
		Upstreams:  []UpstreamView{},
		Sessions:   []control.SessionView{},
		AuditStats: AuditStats{RecentEvents: []audit.Event{}},
	}

	var cfg *config.Config
	if expandedPath != "" {
		if _, statErr := os.Stat(expandedPath); statErr == nil {
			res.Initialized = true
			loaded, loadErr := config.Load(s.ConfigPath)
			if loadErr != nil {
				res.ConfigError = loadErr.Error()
			} else {
				cfg = loaded
				res.StrictAuditBoot = cfg.Security.StrictAuditBoot
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat config: %w", statErr)
		}
	}

	sock := s.overviewSocketPath(cfg)
	client := control.NewClient(sock)
	defer client.Close()

	st, stErr := client.Status()
	if stErr == nil {
		res.DaemonOnline = true
		res.Version = st.Version
		res.PID = st.PID
		res.UptimeSec = st.UptimeSec
		res.ListenAddr = st.ListenAddr
		res.SocketPath = st.SocketPath
	} else if s.ExplicitSocket || !s.IsDaemonUnreachable(stErr) {
		return nil, stErr
	}

	liveByName := make(map[string]control.UpstreamStatus)
	if res.DaemonOnline {
		if live, err := client.Upstreams(); err == nil {
			for _, u := range live {
				liveByName[u.Name] = u
			}
		}
	}

	if cfg != nil {
		seen := make(map[string]struct{}, len(cfg.Upstreams))
		for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
			seen[name] = struct{}{}
			uCfg := cfg.Upstreams[name]
			uSt, ok := liveByName[name]
			if !ok {
				uSt = control.UpstreamStatus{
					Name:      name,
					Transport: uCfg.Transport,
					State:     "offline",
				}
			}
			res.Upstreams = append(res.Upstreams, UpstreamView{
				Name:   name,
				Config: &uCfg,
				Status: uSt,
			})
		}
		for _, name := range slices.Sorted(maps.Keys(liveByName)) {
			if _, ok := seen[name]; !ok {
				res.Upstreams = append(res.Upstreams, UpstreamView{
					Name:   name,
					Status: liveByName[name],
				})
			}
		}
	} else if res.DaemonOnline {
		for _, name := range slices.Sorted(maps.Keys(liveByName)) {
			res.Upstreams = append(res.Upstreams, UpstreamView{
				Name:   name,
				Status: liveByName[name],
			})
		}
	}

	res.UpstreamsTotal = len(res.Upstreams)
	for _, u := range res.Upstreams {
		if u.Status.State == core.StateHealthy {
			res.UpstreamsHealthy++
		}
	}

	if res.DaemonOnline {
		if approvals, err := client.ListApprovals(); err == nil && approvals != nil {
			res.Approvals = approvals
			res.PendingApprovals = len(approvals)
		}
		if sessions, err := client.ListSessions(); err == nil && sessions != nil {
			sortSessionViews(sessions)
			res.Sessions = sessions
		}
		if _, tampered, err := client.ListTOFUWithStatus(); err == nil {
			res.TOFUTampered = tampered
		}
		var events []audit.Event
		_ = client.StreamAudit(ctx, 100, false, func(ev audit.Event) error {
			events = append(events, ev)
			return nil
		})
		res.AuditStats = computeAuditStats(events)
	} else if cfg != nil {
		if events, err := s.TailAuditFile(100); err == nil {
			res.AuditStats = computeAuditStats(events)
		}
		if st, err := s.OpenOfflineTOFUStore(); err == nil {
			res.TOFUTampered = st.IsTampered()
		}
	}

	return res, nil
}

func (s *Service) overviewSocketPath(cfg *config.Config) string {
	if s.ExplicitSocket {
		if sock := config.ExpandPath(strings.TrimSpace(s.SocketPath)); sock != "" {
			return sock
		}
	}
	if cfg != nil {
		if sock := config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket)); sock != "" {
			return sock
		}
	}
	if sock := config.ExpandPath(strings.TrimSpace(s.SocketPath)); sock != "" {
		return sock
	}
	return config.DefaultSocketPath()
}

// =============================================================================
// Helpers
// =============================================================================

func sortSessionViews(list []control.SessionView) {
	slices.SortFunc(list, func(a, b control.SessionView) int {
		return cmp.Or(
			strings.Compare(a.SessionID, b.SessionID),
			strings.Compare(a.ClientID, b.ClientID),
			strings.Compare(a.SessionKey, b.SessionKey),
		)
	})
}

func sortTOFUPins(pins []control.TOFUPin) {
	slices.SortFunc(pins, func(a, b control.TOFUPin) int {
		return cmp.Or(
			strings.Compare(a.Upstream, b.Upstream),
			strings.Compare(a.Tool, b.Tool),
		)
	})
}

func computeAuditStats(events []audit.Event) AuditStats {
	if events == nil {
		events = []audit.Event{}
	}
	stats := AuditStats{
		TotalEvents:  len(events),
		RecentEvents: events,
	}
	if len(events) == 0 {
		return stats
	}

	durations := make([]int64, 0, len(events))
	for _, ev := range events {
		switch ev.Verdict {
		case string(core.ActionAllow):
			stats.AllowCount++
		case string(core.ActionDeny):
			stats.DenyCount++
		case string(core.ActionSuspend):
			stats.SuspendCount++
		case "ERROR":
			stats.ErrorCount++
		}
		if len(ev.Mutations) > 0 {
			stats.MutatedCount++
		}
		durations = append(durations, ev.DurationMs)
	}
	slices.Sort(durations)
	n := len(durations)
	if n%2 == 1 {
		stats.MedianLatencyMs = durations[n/2]
	} else {
		stats.MedianLatencyMs = (durations[n/2-1] + durations[n/2]) / 2
	}
	return stats
}
