package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/detector"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/secrets"
)

// =============================================================================
// Service & core types
// =============================================================================

// Service provides shared administrative operations over outpost.yaml, the
// encrypted vault, TOFU store, diagnostics, and the live daemon control socket.
// Consumed by both internal/cli and internal/ui.
type Service struct {
	ConfigPath     string
	SocketPath     string
	ExplicitSocket bool
	Version        string

	// PullModelFn defaults to detector.Pull; callers/tests may override it
	// to stub model downloads.
	PullModelFn func(ctx context.Context, progress func(file string, written, total int64)) (detector.Resolved, error)
}

// ApplyResult reports whether a persisted config or vault mutation triggered a
// live daemon reload.
type ApplyResult struct {
	Reloaded bool `json:"reloaded"`
}

// criticalFindingKey uniquely identifies a non-accepted CRITICAL preflight
// finding when comparing pre- and post-mutation audit results.
type criticalFindingKey struct {
	code    string
	target  string
	message string
}

// NewService constructs a Service targeting configPath and socketPath.
func NewService(configPath, socketPath string, explicitSocket bool, version string) *Service {
	return &Service{
		ConfigPath:     configPath,
		SocketPath:     socketPath,
		ExplicitSocket: explicitSocket,
		Version:        version,
		PullModelFn:    detector.Pull,
	}
}

// ExpandedConfigPath returns the expanded filesystem path to outpost.yaml.
func (s *Service) ExpandedConfigPath() string {
	if s == nil {
		return ""
	}
	return config.ExpandPath(strings.TrimSpace(s.ConfigPath))
}

// ResolveSocketPath resolves the control-plane Unix socket path using CLI
// precedence:
//  1. Explicit SocketPath when ExplicitSocket is true (must be non-empty).
//  2. server.admin_socket from ConfigPath when loadable and non-empty.
//  3. SocketPath when non-empty.
//  4. config.DefaultSocketPath().
func (s *Service) ResolveSocketPath() (string, error) {
	if s == nil {
		return config.DefaultSocketPath(), nil
	}
	if s.ExplicitSocket {
		sock := config.ExpandPath(strings.TrimSpace(s.SocketPath))
		if sock == "" {
			return "", errors.New("socket path must not be empty")
		}
		return sock, nil
	}
	if strings.TrimSpace(s.ConfigPath) != "" {
		cfg, err := config.Load(s.ConfigPath)
		if err == nil {
			if sock := config.ExpandPath(strings.TrimSpace(cfg.Server.AdminSocket)); sock != "" {
				return sock, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("load config %s: %w", s.ConfigPath, err)
		}
	}
	if sock := config.ExpandPath(strings.TrimSpace(s.SocketPath)); sock != "" {
		return sock, nil
	}
	return config.DefaultSocketPath(), nil
}

// IsDaemonUnreachable reports whether err reflects a local Unix socket dial
// failure rather than an HTTP error returned by a running daemon.
func (s *Service) IsDaemonUnreachable(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}

// ControlClient resolves the daemon socket path and returns a new control.Client.
func (s *Service) ControlClient() (*control.Client, error) {
	sock, err := s.ResolveSocketPath()
	if err != nil {
		return nil, err
	}
	return control.NewClient(sock), nil
}

// ApplyConfigChange serializes a config mutation under config.WithLock, blocks
// new CRITICAL preflight findings when StrictAuditBoot is enabled, saves
// atomically via config.Save, and reloads a live daemon unless noReload is set.
func (s *Service) ApplyConfigChange(noReload bool, mutate func(*config.Config) error) (ApplyResult, error) {
	var res ApplyResult
	if s == nil {
		return res, errors.New("admin service is nil")
	}
	if err := config.WithLock(s.ConfigPath, func() error {
		cfg, err := config.Load(s.ConfigPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: %w", ErrConfigNotFound, err)
			}
			return err
		}
		before := preflight.CheckConfig(cfg)
		if err := mutate(cfg); err != nil {
			return err
		}
		if cfg.Security.StrictAuditBoot {
			added := NewCriticalFindings(before, preflight.CheckConfig(cfg))
			if len(added) > 0 {
				return FormatCriticalFindingsError(
					"refusing to save config (new CRITICAL findings under strict_audit_boot)",
					added,
				)
			}
		}
		return config.Save(s.ConfigPath, cfg)
	}); err != nil {
		return res, err
	}

	if noReload {
		return res, nil
	}
	reloaded, err := s.TryReloadDaemon()
	res.Reloaded = reloaded
	if err != nil {
		return res, fmt.Errorf("config saved, but live reload failed: %w", err)
	}
	return res, nil
}

// TryReloadDaemon resolves the daemon socket and issues a reload request,
// ignoring unreachable-socket errors unless ExplicitSocket is set.
func (s *Service) TryReloadDaemon() (bool, error) {
	client, err := s.ControlClient()
	if err != nil {
		return false, err
	}
	defer client.Close()

	err = client.Reload()
	if err == nil {
		return true, nil
	}
	if !s.ExplicitSocket && s.IsDaemonUnreachable(err) {
		return false, nil
	}
	return false, err
}

// ReloadDaemon explicitly triggers a live daemon reload and fails if the daemon
// is unreachable.
func (s *Service) ReloadDaemon() error {
	client, err := s.ControlClient()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Reload()
}

// OpenVault loads ConfigPath and opens the configured encrypted secrets.Vault.
func (s *Service) OpenVault() (*secrets.Vault, *config.Config, error) {
	if s == nil {
		return nil, nil, errors.New("admin service is nil")
	}
	cfg, err := config.Load(s.ConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %w", ErrConfigNotFound, err)
		}
		return nil, nil, err
	}
	v, err := secrets.OpenVault(
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.MasterKeyPath)),
		config.ExpandPath(strings.TrimSpace(cfg.Secrets.VaultPath)),
	)
	if err != nil {
		return nil, nil, err
	}
	return v, cfg, nil
}

// NewCriticalFindings returns every non-accepted CRITICAL finding in after that
// exceeds the count of matching findings in before so pre-existing issues do
// not block unrelated config edits.
func NewCriticalFindings(before, after []preflight.Finding) []preflight.Finding {
	counts := make(map[criticalFindingKey]int)
	for _, f := range before {
		if f.Severity == preflight.SeverityCritical && !f.Accepted {
			k := criticalFindingKey{code: f.Code, target: f.Target, message: f.Message}
			counts[k]++
		}
	}
	var added []preflight.Finding
	for _, f := range after {
		if f.Severity != preflight.SeverityCritical || f.Accepted {
			continue
		}
		k := criticalFindingKey{code: f.Code, target: f.Target, message: f.Message}
		if counts[k] > 0 {
			counts[k]--
			continue
		}
		added = append(added, f)
	}
	return added
}

// FormatCriticalFindingsError formats non-accepted CRITICAL findings into a
// bulleted error prefixed with prefix.
func FormatCriticalFindingsError(prefix string, findings []preflight.Finding) error {
	lines := make([]string, 0, len(findings))
	for _, f := range findings {
		lines = append(lines, fmt.Sprintf("%s (%s): %s", f.Code, f.Target, f.Message))
	}
	return fmt.Errorf("%s:\n  - %s", prefix, strings.Join(lines, "\n  - "))
}
