package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ADPer0705/outpost/internal/audit"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/preflight"
	"github.com/ADPer0705/outpost/internal/secrets"
	"gopkg.in/yaml.v3"
)

// =============================================================================
// Errors & Types
// =============================================================================

var (
	// ErrConfigNotFound indicates outpost.yaml does not exist on disk.
	ErrConfigNotFound = errors.New("config file not found")
	// ErrConfigConflict indicates a concurrent on-disk modification invalidated
	// the caller's expected SHA-256 ETag.
	ErrConfigConflict = errors.New("config file changed on disk (conflict)")
)

// ConfigSnapshot represents the current state of outpost.yaml, including broken
// YAML recovery metadata when the file exists on disk but fails parsing or
// validation.
type ConfigSnapshot struct {
	Initialized     bool           `json:"initialized"`
	ConfigPath      string         `json:"config_path"`
	Config          *config.Config `json:"config,omitempty"`
	RawYAML         string         `json:"raw_yaml,omitempty"`
	Hash            string         `json:"hash,omitempty"`
	ValidationError string         `json:"validation_error,omitempty"`
}

// SettingsPatch updates non-nil top-level settings sections while preserving
// upstreams, policies, auth clients, and accepted_risks waivers.
type SettingsPatch struct {
	Server        *config.ServerConfig        `json:"server,omitempty"`
	Secrets       *config.SecretsConfig       `json:"secrets,omitempty"`
	Observability *config.ObservabilityConfig `json:"observability,omitempty"`
	Security      *SecuritySettingsPatch      `json:"security,omitempty"`
}

// SecuritySettingsPatch updates non-nil security sub-configurations while
// preserving Security.AcceptedRisks.
type SecuritySettingsPatch struct {
	StrictAuditBoot *bool                   `json:"strict_audit_boot,omitempty"`
	TOFU            *config.TOFUConfig      `json:"tofu,omitempty"`
	DLP             *config.DLPConfig       `json:"dlp,omitempty"`
	Taint           *config.TaintConfig     `json:"taint,omitempty"`
	Detector        *config.DetectorConfig  `json:"detector,omitempty"`
	HITL            *config.HITLConfig      `json:"hitl,omitempty"`
	RateLimit       *config.RateLimitConfig `json:"rate_limit,omitempty"`
	AuditSign       *config.AuditSignConfig `json:"audit_sign,omitempty"`
}

// RawYAMLPreview reports schema validation and strict_audit_boot preflight
// simulation results for proposed raw YAML content.
type RawYAMLPreview struct {
	Valid           bool                `json:"valid"`
	ValidationError string              `json:"validation_error,omitempty"`
	NewCritical     []preflight.Finding `json:"new_critical,omitempty"`
	AllFindings     []preflight.Finding `json:"all_findings,omitempty"`
	StrictAuditBoot bool                `json:"strict_audit_boot"`
	Blocked         bool                `json:"blocked"`
}

// InitResult summarizes artifacts provisioned by Service.Init.
type InitResult struct {
	Status        string   `json:"status"`
	ConfigPath    string   `json:"config"`
	MasterKeyPath string   `json:"master_key"`
	VaultPath     string   `json:"vault"`
	AuditPrivPath string   `json:"audit_priv"`
	AuditPubPath  string   `json:"audit_pub"`
	Warnings      []string `json:"warnings,omitempty"`
}

// =============================================================================
// Config Operations
// =============================================================================

// GetConfig reads outpost.yaml and computes its SHA-256 hash. If the file
// exists on disk but fails config.Load, GetConfig returns Initialized: true
// alongside RawYAML, Hash, and ValidationError (with Config: nil) so operators
// can repair broken YAML.
func (s *Service) GetConfig() (*ConfigSnapshot, error) {
	target := s.ExpandedConfigPath()
	if target == "" {
		return nil, errors.New("config path must not be empty")
	}
	raw, err := os.ReadFile(target)
	if errors.Is(err, os.ErrNotExist) {
		return &ConfigSnapshot{
			Initialized: false,
			ConfigPath:  target,
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	hash := sha256Hex(raw)
	cfg, loadErr := config.Load(s.ConfigPath)
	if loadErr != nil {
		return &ConfigSnapshot{
			Initialized:     true,
			ConfigPath:      target,
			RawYAML:         string(raw),
			Hash:            hash,
			ValidationError: loadErr.Error(),
		}, nil
	}
	return &ConfigSnapshot{
		Initialized: true,
		ConfigPath:  target,
		Config:      cfg,
		RawYAML:     string(raw),
		Hash:        hash,
	}, nil
}

// UpdateSettings updates only non-nil settings sections inside config.WithLock,
// preserving AcceptedRisks, Upstreams, Policies, and Auth.
func (s *Service) UpdateSettings(patch SettingsPatch, noReload bool) (ApplyResult, error) {
	return s.ApplyConfigChange(noReload, func(cfg *config.Config) error {
		if patch.Server != nil {
			cfg.Server = *patch.Server
		}
		if patch.Secrets != nil {
			cfg.Secrets = *patch.Secrets
		}
		if patch.Observability != nil {
			cfg.Observability = *patch.Observability
		}
		if patch.Security != nil {
			if patch.Security.StrictAuditBoot != nil {
				cfg.Security.StrictAuditBoot = *patch.Security.StrictAuditBoot
			}
			if patch.Security.TOFU != nil {
				cfg.Security.TOFU = *patch.Security.TOFU
			}
			if patch.Security.DLP != nil {
				cfg.Security.DLP = *patch.Security.DLP
			}
			if patch.Security.Taint != nil {
				cfg.Security.Taint = *patch.Security.Taint
			}
			if patch.Security.Detector != nil {
				cfg.Security.Detector = *patch.Security.Detector
			}
			if patch.Security.HITL != nil {
				cfg.Security.HITL = *patch.Security.HITL
			}
			if patch.Security.RateLimit != nil {
				cfg.Security.RateLimit = *patch.Security.RateLimit
			}
			if patch.Security.AuditSign != nil {
				cfg.Security.AuditSign = *patch.Security.AuditSign
			}
		}
		return nil
	})
}

// ValidateRawYAML parses rawYAML as a single strict YAML document, validates
// schema invariants, and simulates strict_audit_boot preflight diff against
// the current on-disk config (if loadable).
func (s *Service) ValidateRawYAML(rawYAML string) (*RawYAMLPreview, error) {
	editedCfg, err := parseRawYAMLConfig(rawYAML)
	if err != nil {
		return &RawYAMLPreview{
			Valid:           false,
			ValidationError: err.Error(),
		}, nil
	}

	all := preflight.CheckConfig(editedCfg)
	if all == nil {
		all = []preflight.Finding{}
	}

	var before []preflight.Finding
	if s != nil && strings.TrimSpace(s.ConfigPath) != "" {
		if origCfg, loadErr := config.Load(s.ConfigPath); loadErr == nil {
			before = preflight.CheckConfig(origCfg)
		}
	}
	added := NewCriticalFindings(before, all)
	blocked := editedCfg.Security.StrictAuditBoot && len(added) > 0
	return &RawYAMLPreview{
		Valid:           true,
		NewCritical:     added,
		AllFindings:     all,
		StrictAuditBoot: editedCfg.Security.StrictAuditBoot,
		Blocked:         blocked,
	}, nil
}

// SaveRawYAML validates rawYAML as a single strict YAML document, checks
// strict_audit_boot new CRITICAL findings, verifies expectedHash under
// config.WithLock (returning ErrConfigConflict on mismatch), writes the raw
// bytes atomically (0600) preserving comments, and reloads unless noReload.
func (s *Service) SaveRawYAML(rawYAML, expectedHash string, noReload bool) (ApplyResult, error) {
	var res ApplyResult
	if s == nil {
		return res, errors.New("admin service is nil")
	}
	editedCfg, err := parseRawYAMLConfig(rawYAML)
	if err != nil {
		return res, fmt.Errorf("invalid config YAML: %w", err)
	}

	target := s.ExpandedConfigPath()
	if target == "" {
		return res, errors.New("config path must not be empty")
	}

	if err := config.WithLock(s.ConfigPath, func() error {
		curBytes, readErr := os.ReadFile(target)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				if expectedHash != "" {
					return ErrConfigConflict
				}
				return fmt.Errorf("%w: %w", ErrConfigNotFound, readErr)
			}
			return fmt.Errorf("re-read config before save: %w", readErr)
		}
		if expectedHash != "" && sha256Hex(curBytes) != expectedHash {
			return ErrConfigConflict
		}
		if editedCfg.Security.StrictAuditBoot {
			var before []preflight.Finding
			if origCfg, origErr := parseRawYAMLConfig(string(curBytes)); origErr == nil {
				before = preflight.CheckConfig(origCfg)
			}
			added := NewCriticalFindings(before, preflight.CheckConfig(editedCfg))
			if len(added) > 0 {
				return FormatCriticalFindingsError(
					"edited config rejected under strict_audit_boot (original unchanged)",
					added,
				)
			}
		}
		return WriteAtomicRawBytes(target, []byte(rawYAML))
	}); err != nil {
		return res, err
	}

	if noReload {
		return res, nil
	}
	reloaded, reloadErr := s.TryReloadDaemon()
	res.Reloaded = reloaded
	if reloadErr != nil {
		return res, fmt.Errorf("config saved, but live reload failed: %w", reloadErr)
	}
	return res, nil
}

// Init provisions 0700 directories, master key, empty vault, Ed25519 audit
// signing keypair, and starter outpost.yaml.
func (s *Service) Init(force bool) (*InitResult, error) {
	if s == nil {
		return nil, errors.New("admin service is nil")
	}
	cfgPath := s.ExpandedConfigPath()
	if cfgPath == "" {
		return nil, errors.New("config path must not be empty")
	}
	cfgDir := filepath.Dir(cfgPath)

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		return nil, err
	}

	if _, err := os.Stat(cfgPath); err == nil {
		if !force {
			return nil, fmt.Errorf(
				"config already exists at %s (use --force to overwrite)",
				cfgPath,
			)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat config: %w", err)
	}

	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := verifyDirWritable(cfgDir); err != nil {
		return nil, fmt.Errorf("config directory %s not writable: %w", cfgDir, err)
	}
	if err := verifyDirWritable(dataDir); err != nil {
		return nil, fmt.Errorf("data directory %s not writable: %w", dataDir, err)
	}

	var warnings []string
	if force {
		warnings = append(warnings,
			"--force will overwrite existing keys/vault and break "+
				"verification continuity with prior audit logs signed by the old key",
		)
	}

	sockPath := strings.TrimSpace(s.SocketPath)
	if sockPath == "" {
		sockPath = config.DefaultSocketPath()
	}

	cfg := config.DefaultConfig(cfgDir, dataDir, sockPath)
	keyPath := config.ExpandPath(cfg.Secrets.MasterKeyPath)
	vaultPath := config.ExpandPath(cfg.Secrets.VaultPath)

	initKey, err := needsInit(keyPath, force)
	if err != nil {
		return nil, fmt.Errorf("stat master key: %w", err)
	}
	if initKey {
		if err := secrets.GenerateMasterKey(keyPath); err != nil {
			return nil, fmt.Errorf("generate master key: %w", err)
		}
	}

	vault, err := secrets.OpenVault(keyPath, vaultPath)
	if err != nil {
		return nil, err
	}
	initVault, err := needsInit(vaultPath, force)
	if err != nil {
		return nil, fmt.Errorf("stat vault: %w", err)
	}
	if initVault {
		if err := vault.InitEmpty(); err != nil {
			return nil, fmt.Errorf("init vault: %w", err)
		}
	}

	auditPriv := config.ExpandPath(cfg.Security.AuditSign.PrivateKeyPath)
	auditPub := config.ExpandPath(cfg.Security.AuditSign.PublicKeyPath)
	if force {
		var rmErrs []error
		if err := os.Remove(auditPriv); err != nil && !errors.Is(err, os.ErrNotExist) {
			rmErrs = append(rmErrs, fmt.Errorf("remove existing audit key: %w", err))
		}
		if err := os.Remove(auditPub); err != nil && !errors.Is(err, os.ErrNotExist) {
			rmErrs = append(rmErrs, fmt.Errorf("remove existing audit public key: %w", err))
		}
		if err := errors.Join(rmErrs...); err != nil {
			return nil, err
		}
	}
	if _, err := audit.LoadOrCreateSigner(auditPriv, auditPub); err != nil {
		return nil, fmt.Errorf("generate audit signing keypair: %w", err)
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		return nil, err
	}

	return &InitResult{
		Status:        "initialized",
		ConfigPath:    cfgPath,
		MasterKeyPath: keyPath,
		VaultPath:     vaultPath,
		AuditPrivPath: auditPriv,
		AuditPubPath:  auditPub,
		Warnings:      warnings,
	}, nil
}

// =============================================================================
// Helpers
// =============================================================================

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func parseRawYAMLConfig(rawYAML string) (*config.Config, error) {
	var cfg config.Config
	data := []byte(rawYAML)
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		err := dec.Decode(&cfg)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config yaml: %w", err)
		}
		if err == nil {
			var extra any
			if err := dec.Decode(&extra); err == nil {
				return nil, fmt.Errorf("parse config yaml: multiple YAML documents are not supported")
			} else if !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("parse config yaml: %w", err)
			}
		}
	}
	if cfg.Upstreams == nil {
		cfg.Upstreams = make(map[string]config.UpstreamConfig)
	}
	if cfg.Policies == nil {
		cfg.Policies = make(map[string]config.PolicyProfile)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// WriteAtomicRawBytes atomically replaces target with raw YAML bytes under
// 0600 permissions (preserving comments) and syncs both the temp file and
// parent directory.
func WriteAtomicRawBytes(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".outpost-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	cleanup = false
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// VerifyDirWritable checks that dir allows creating and removing files.
func VerifyDirWritable(dir string) error {
	return verifyDirWritable(dir)
}

// NeedsInit reports whether the artifact at path should be (re)created.
func NeedsInit(path string, force bool) (bool, error) {
	return needsInit(path, force)
}

func verifyDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".outpost-write-check-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func needsInit(path string, force bool) (bool, error) {
	if force {
		return true, nil
	}
	_, err := os.Stat(path)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}
