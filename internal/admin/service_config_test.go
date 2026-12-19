package admin_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
)

func TestInitAndPermissions(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "rt"))

	cfgPath := filepath.Join(cfgDir, "outpost", "outpost.yaml")
	svc := admin.NewService(cfgPath, "", false, "1.0.0")

	res, err := svc.Init(false)
	if err != nil {
		t.Fatalf("Init(false): %v", err)
	}
	if res.Status != "initialized" || len(res.Warnings) != 0 {
		t.Fatalf("unexpected InitResult: %+v", res)
	}
	for _, p := range []string{res.ConfigPath, res.MasterKeyPath, res.VaultPath, res.AuditPrivPath} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("Stat(%s): %v", p, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %04o, want 0600", p, info.Mode().Perm())
		}
	}
	if info, err := os.Stat(filepath.Dir(res.ConfigPath)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("config dir perm/stat: info=%v err=%v", info, err)
	}

	// Second Init without force must fail.
	if _, err := svc.Init(false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists error, got %v", err)
	}

	// Init with force emits key-continuity warning and overwrites.
	forceRes, err := svc.Init(true)
	if err != nil {
		t.Fatalf("Init(true): %v", err)
	}
	if len(forceRes.Warnings) == 0 || !strings.Contains(forceRes.Warnings[0], "--force") {
		t.Fatalf("expected --force warning, got %+v", forceRes.Warnings)
	}
}

func TestApplyConfigChangeFlockSerializationAndStrictAuditBoot(t *testing.T) {
	env := newTestAdminEnv(t)

	// 1. Concurrent goroutines adding distinct clients under flock must lose zero updates.
	const workers = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("worker-%02d", idx)
			_, err := env.Svc.ApplyConfigChange(true, func(cfg *config.Config) error {
				cfg.Auth.Clients = append(cfg.Auth.Clients, config.ClientConfig{
					ID:            id,
					TokenHash:     "sha256:" + strings.Repeat("a", 64),
					PolicyProfile: "dev-standard",
				})
				return nil
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ApplyConfigChange failed: %v", err)
	}

	cfg := mustLoadConfig(t, env.ConfigPath)
	if len(cfg.Auth.Clients) != workers {
		t.Fatalf("expected %d clients after concurrent ApplyConfigChange, got %d", workers, len(cfg.Auth.Clients))
	}
	if info, err := os.Stat(env.ConfigPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config perm = %v err=%v, want 0600", info.Mode().Perm(), err)
	}

	// 2. strict_audit_boot rejects new CRITICAL findings (unsandboxed stdio upstream).
	_, err := env.Svc.ApplyConfigChange(true, func(cfg *config.Config) error {
		cfg.Upstreams["unsafe_stdio"] = config.UpstreamConfig{
			Transport:   "stdio",
			Command:     "/bin/true",
			Trust:       "untrusted",
			Sensitivity: "internal",
			Sandbox:     config.SandboxConfig{Enabled: false},
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected strict_audit_boot rejection, got %v", err)
	}
	cfgAfter := mustLoadConfig(t, env.ConfigPath)
	if _, exists := cfgAfter.Upstreams["unsafe_stdio"]; exists {
		t.Fatal("rejected upstream should not be persisted on disk")
	}

	// 3. Pre-existing CRITICAL finding (when saved with strict_audit_boot=false, then flipped)
	// must not block unrelated edits.
	cfgAfter.Security.StrictAuditBoot = false
	cfgAfter.Upstreams["legacy_unsafe"] = config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "/bin/true",
		Trust:       "untrusted",
		Sensitivity: "internal",
		Sandbox:     config.SandboxConfig{Enabled: false},
	}
	mustSaveConfig(t, env.ConfigPath, cfgAfter)
	cfgAfter.Security.StrictAuditBoot = true
	mustSaveConfig(t, env.ConfigPath, cfgAfter)

	if _, err := env.Svc.AddClient("unrelated-client", "dev-standard", true); err != nil {
		t.Fatalf("expected unrelated edit to succeed despite pre-existing CRITICAL finding: %v", err)
	}
}

func TestGetConfigBrokenYAMLRecoveryAndSaveRawYAML(t *testing.T) {
	// 1. Uninitialized path -> Initialized: false.
	uninitPath := filepath.Join(t.TempDir(), "missing.yaml")
	uninitSvc := admin.NewService(uninitPath, "", false, "1.0.0")
	snap, err := uninitSvc.GetConfig()
	if err != nil {
		t.Fatalf("GetConfig uninit: %v", err)
	}
	if snap.Initialized || snap.Config != nil || snap.ConfigPath != uninitPath {
		t.Fatalf("unexpected uninit snapshot: %+v", snap)
	}

	// 2. Valid initialized config -> Initialized: true, Config != nil, matching Hash.
	env := newTestAdminEnv(t)
	snap, err = env.Svc.GetConfig()
	if err != nil {
		t.Fatalf("GetConfig valid: %v", err)
	}
	if !snap.Initialized || snap.Config == nil || snap.Hash == "" || snap.ValidationError != "" {
		t.Fatalf("unexpected valid snapshot: %+v", snap)
	}

	// 3. Broken YAML on disk -> GetConfig returns Initialized: true, RawYAML, Hash, ValidationError.
	origBytes, err := os.ReadFile(env.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	brokenYAML := "server:\n  ui_listen: 0.0.0.0:30001\n"
	if err := os.WriteFile(env.ConfigPath, []byte(brokenYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	brokenSnap, err := env.Svc.GetConfig()
	if err != nil {
		t.Fatalf("GetConfig broken YAML should not return error, got: %v", err)
	}
	if !brokenSnap.Initialized || brokenSnap.Config != nil ||
		brokenSnap.RawYAML != brokenYAML || brokenSnap.Hash == "" ||
		!strings.Contains(brokenSnap.ValidationError, "ui_listen host must be loopback") {
		t.Fatalf("unexpected broken YAML snapshot: %+v", brokenSnap)
	}

	// ValidateRawYAML reports invalid on unknown fields & multi-doc, valid on good YAML.
	prevBad, err := env.Svc.ValidateRawYAML("unknown_key: true\n")
	if err != nil || prevBad.Valid || prevBad.ValidationError == "" {
		t.Fatalf("ValidateRawYAML unknown field = (%+v, %v)", prevBad, err)
	}
	prevMulti, err := env.Svc.ValidateRawYAML(string(origBytes) + "\n---\nserver:\n  listen: 127.0.0.1:30000\n")
	if err != nil || prevMulti.Valid {
		t.Fatalf("ValidateRawYAML multi-doc = (%+v, %v)", prevMulti, err)
	}

	// SaveRawYAML rejects stale ETag with ErrConfigConflict.
	_, err = env.Svc.SaveRawYAML(string(origBytes), strings.Repeat("0", 64), true)
	if !errors.Is(err, admin.ErrConfigConflict) {
		t.Fatalf("expected ErrConfigConflict on stale ETag, got %v", err)
	}

	// Restore valid YAML with comment via SaveRawYAML using brokenSnap.Hash.
	commentedYAML := "# Operator comment preserved\n" + string(origBytes)
	if _, err := env.Svc.SaveRawYAML(commentedYAML, brokenSnap.Hash, true); err != nil {
		t.Fatalf("SaveRawYAML repair: %v", err)
	}
	savedBytes, err := os.ReadFile(env.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(savedBytes) != commentedYAML {
		t.Fatalf("SaveRawYAML did not preserve comments verbatim:\ngot:\n%s", savedBytes)
	}
	if info, err := os.Stat(env.ConfigPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("SaveRawYAML perm = %v err=%v, want 0600", info.Mode().Perm(), err)
	}

	// SaveRawYAML rejects new strict_audit_boot violation and leaves disk unchanged.
	curSum := sha256.Sum256(savedBytes)
	curHash := hex.EncodeToString(curSum[:])
	unsafeYAML := strings.Replace(
		commentedYAML,
		"upstreams: {}",
		"upstreams:\n  bad:\n    transport: stdio\n    command: /bin/true\n    sandbox:\n      enabled: false",
		1,
	)
	prevUnsafe, err := env.Svc.ValidateRawYAML(unsafeYAML)
	if err != nil || !prevUnsafe.Valid || !prevUnsafe.Blocked || len(prevUnsafe.NewCritical) == 0 {
		t.Fatalf("ValidateRawYAML strict_audit_boot preview = (%+v, %v)", prevUnsafe, err)
	}
	if _, err := env.Svc.SaveRawYAML(unsafeYAML, curHash, true); err == nil || !strings.Contains(err.Error(), "strict_audit_boot") {
		t.Fatalf("expected SaveRawYAML strict_audit_boot error, got %v", err)
	}
	afterRejected, _ := os.ReadFile(env.ConfigPath)
	if string(afterRejected) != commentedYAML {
		t.Fatal("rejected SaveRawYAML modified config on disk")
	}
}

func TestUpdateSettingsPreservesOtherSectionsAndResolveSocket(t *testing.T) {
	env := newTestAdminEnv(t)
	if _, err := env.Svc.AddClient("keep-me", "dev-standard", true); err != nil {
		t.Fatalf("AddClient: %v", err)
	}

	// Update only server.ui_listen and security.dlp.
	cfg := mustLoadConfig(t, env.ConfigPath)
	srvPatch := cfg.Server
	srvPatch.UIListen = "127.0.0.1:30099"
	dlpPatch := cfg.Security.DLP
	dlpPatch.EntropyThreshold = 5.25
	strict := false
	if _, err := env.Svc.UpdateSettings(admin.SettingsPatch{
		Server: &srvPatch,
		Security: &admin.SecuritySettingsPatch{
			StrictAuditBoot: &strict,
			DLP:             &dlpPatch,
		},
	}, true); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	updated := mustLoadConfig(t, env.ConfigPath)
	if updated.Server.UIListen != "127.0.0.1:30099" ||
		updated.Security.StrictAuditBoot ||
		updated.Security.DLP.EntropyThreshold != 5.25 ||
		len(updated.Auth.Clients) != 1 || updated.Auth.Clients[0].ID != "keep-me" ||
		len(updated.Policies) == 0 {
		t.Fatalf("UpdateSettings failed to update or clobbered fields: %+v", updated)
	}

	// ResolveSocketPath validation for explicit empty socket.
	emptySockSvc := admin.NewService(env.ConfigPath, "   ", true, "1.0.0")
	if _, err := emptySockSvc.ResolveSocketPath(); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty socket error, got %v", err)
	}
	resolved, err := env.Svc.ResolveSocketPath()
	if err != nil || resolved != env.SocketPath {
		t.Fatalf("ResolveSocketPath = (%q, %v), want %q", resolved, err, env.SocketPath)
	}
}
