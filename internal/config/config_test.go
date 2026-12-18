package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	t.Setenv("OUTPOST_TEST_SUB", "nested/dir")

	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"~", home},
		{"~/outpost.yaml", filepath.Join(home, "outpost.yaml")},
		{"~/$OUTPOST_TEST_SUB/cfg.yaml", filepath.Join(home, "nested/dir/cfg.yaml")},
		{"/tmp/$OUTPOST_TEST_SUB", "/tmp/nested/dir"},
	}
	for _, tc := range tests {
		if got := ExpandPath(tc.in); got != tc.want {
			t.Errorf("ExpandPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBoolVal(t *testing.T) {
	if !BoolVal(nil, true) || BoolVal(nil, false) {
		t.Fatal("BoolVal(nil, def) did not return default")
	}
	if BoolVal(new(false), true) {
		t.Fatal("BoolVal(&false, true) = true, want false")
	}
	if !BoolVal(new(true), false) {
		t.Fatal("BoolVal(&true, false) = false, want true")
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "outpost.yaml")

	cfg := DefaultConfig("~/cfg", "~/data", filepath.Join(dir, "admin.sock"))
	cfg.Upstreams = nil
	cfg.Policies = nil

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}

	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q", e.Name())
		}
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Upstreams == nil || loaded.Policies == nil {
		t.Fatalf(
			"expected non-nil maps after Load, got Upstreams=%v Policies=%v",
			loaded.Upstreams,
			loaded.Policies,
		)
	}
	if loaded.Secrets.MasterKeyPath != "~/cfg/master.key" {
		t.Fatalf("expected unexpanded path preserved, got %q", loaded.Secrets.MasterKeyPath)
	}
	if loaded.Server.Listen != DefaultListenAddr {
		t.Fatalf("unexpected Listen: %q", loaded.Server.Listen)
	}
}

func TestDefaultSocketPath(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1234")
	wantSock := filepath.Join("/run/user/1234", "outpost", "admin.sock")
	if got := DefaultSocketPath(); got != wantSock {
		t.Fatalf("DefaultSocketPath with XDG_RUNTIME_DIR = %q, want %q", got, wantSock)
	}

	t.Setenv("XDG_RUNTIME_DIR", "relative/runtime")
	gotRelFallback := DefaultSocketPath()
	if !strings.HasPrefix(gotRelFallback, os.TempDir()) ||
		!strings.HasSuffix(gotRelFallback, ".sock") ||
		!strings.Contains(gotRelFallback, "outpost-") {
		t.Fatalf(
			"unexpected fallback DefaultSocketPath for relative XDG_RUNTIME_DIR: %q",
			gotRelFallback,
		)
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	gotFallback := DefaultSocketPath()
	if !strings.HasPrefix(gotFallback, os.TempDir()) ||
		!strings.HasSuffix(gotFallback, ".sock") ||
		!strings.Contains(gotFallback, "outpost-") {
		t.Fatalf("unexpected fallback DefaultSocketPath: %q", gotFallback)
	}
}

func TestDefaultDataDir(t *testing.T) {
	absData := t.TempDir()
	t.Setenv("XDG_DATA_HOME", absData)
	got, err := DefaultDataDir()
	if err != nil {
		t.Fatalf("DefaultDataDir: %v", err)
	}
	if want := filepath.Join(absData, "outpost"); got != want {
		t.Fatalf("DefaultDataDir with XDG_DATA_HOME = %q, want %q", got, want)
	}

	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_DATA_HOME", "relative/data")
	gotRel, err := DefaultDataDir()
	if err != nil {
		t.Fatalf("DefaultDataDir(relative): %v", err)
	}
	if want := filepath.Join(homeDir, ".local", "share", "outpost"); gotRel != want {
		t.Fatalf("DefaultDataDir(relative) = %q, want %q", gotRel, want)
	}

	t.Setenv("XDG_DATA_HOME", "")
	gotEmpty, err := DefaultDataDir()
	if err != nil {
		t.Fatalf("DefaultDataDir(empty): %v", err)
	}
	if want := filepath.Join(homeDir, ".local", "share", "outpost"); gotEmpty != want {
		t.Fatalf("DefaultDataDir(empty) = %q, want %q", gotEmpty, want)
	}
}

func TestDefaultSandboxROBinds(t *testing.T) {
	binds := DefaultSandboxROBinds()
	if len(binds) == 0 {
		t.Fatal("DefaultSandboxROBinds returned empty slice")
	}
	first := binds[0]
	binds[0] = "/mutated"
	fresh := DefaultSandboxROBinds()
	if fresh[0] != first {
		t.Fatalf(
			"DefaultSandboxROBinds shared backing array: got %q, want %q",
			fresh[0],
			first,
		)
	}
}

func TestDefaultConfigDefaults(t *testing.T) {
	cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate(): %v", err)
	}
	if len(cfg.Upstreams) != 0 {
		t.Fatalf("DefaultConfig Upstreams = %v, want empty map", cfg.Upstreams)
	}
	prof, ok := cfg.Policies["dev-standard"]
	if !ok {
		t.Fatal("DefaultConfig missing dev-standard profile")
	}
	if prof.Default != "deny" || len(prof.Rules) != 0 {
		t.Fatalf("dev-standard = %+v, want deny-by-default with no rules", prof)
	}
	if !cfg.Security.StrictAuditBoot {
		t.Fatal("DefaultConfig Security.StrictAuditBoot = false, want true")
	}
	if cfg.Security.HITL.RequireTOTPForDestructive {
		t.Fatal("DefaultConfig RequireTOTPForDestructive = true, want false")
	}
	if cfg.Server.RequireSessionID {
		t.Fatal("DefaultConfig Server.RequireSessionID = true, want false")
	}
}

func TestPersistenceAndLocking(t *testing.T) {
	cfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")

	for _, emptyPath := range []string{"", "   "} {
		_, err := Load(emptyPath)
		if err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("Load(%q) err = %v, want empty-path error", emptyPath, err)
		}
		if err := Save(emptyPath, cfg); err == nil ||
			!strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("Save(%q) err = %v, want empty-path error", emptyPath, err)
		}
		if err := WithLock(emptyPath, func() error { return nil }); err == nil ||
			!strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("WithLock(%q) err = %v, want empty-path error", emptyPath, err)
		}
	}

	p := filepath.Join(t.TempDir(), "outpost.yaml")
	if err := WithLock(p, nil); err == nil ||
		!strings.Contains(err.Error(), "callback is nil") {
		t.Fatalf("WithLock(nil) err = %v, want nil callback error", err)
	}
	ran := false
	if err := WithLock(p, func() error {
		ran = true
		return Save(p, cfg)
	}); err != nil || !ran {
		t.Fatalf("WithLock save err = %v, ran = %v", err, ran)
	}
	if _, err := os.Stat(p + ".lock"); err != nil {
		t.Fatalf("expected lock file at %s.lock: %v", p, err)
	}

	if err := Save(p, nil); err == nil || !strings.Contains(err.Error(), "config is nil") {
		t.Fatalf("Save(nil) err = %v, want nil-config error", err)
	}

	invalidCfg := DefaultConfig("/tmp/cfg", "/tmp/data", "/tmp/admin.sock")
	invalidCfg.Server.MaxBodyBytes = -1
	if err := Save(p, invalidCfg); err == nil ||
		!strings.Contains(err.Error(), "validate config") {
		t.Fatalf("Save(invalidCfg) err = %v, want validation error", err)
	}

	multiDoc := "server:\n  listen: 127.0.0.1:30000\n---\nserver:\n  listen: 127.0.0.1:30001\n"
	if err := os.WriteFile(p, []byte(multiDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("Load(multiDoc) err = %v, want multi-document error", err)
	}

	// Comment-only YAML files and trailing comments must both load cleanly.
	commentOnly := "# empty outpost configuration\n# second comment\n"
	if err := os.WriteFile(p, []byte(commentOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedCommentOnly, err := Load(p)
	if err != nil {
		t.Fatalf("Load(comment-only yaml) err = %v", err)
	}
	if loadedCommentOnly.Upstreams == nil || loadedCommentOnly.Policies == nil {
		t.Fatal("expected initialized Upstreams/Policies maps for comment-only YAML")
	}

	withComments := "server:\n  listen: 127.0.0.1:30000\n# trailing comment\n"
	if err := os.WriteFile(p, []byte(withComments), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatalf("Load(single doc with trailing comment) err = %v", err)
	}

	// Non-finite floats parsed from YAML (.nan / .inf) must fail Validate.
	for _, yamlText := range []string{
		"security:\n  dlp:\n    entropy_threshold: .nan\n",
		"security:\n  rate_limit:\n    requests_per_sec: .inf\n",
		"security:\n  taint:\n    semantic_suspend_threshold: .nan\n",
	} {
		if err := os.WriteFile(p, []byte(yamlText), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "finite number") {
			t.Fatalf("Load(%q) err = %v, want finite number error", yamlText, err)
		}
	}
}

func TestClientConfigJSONTags(t *testing.T) {
	raw, err := json.Marshal(ClientConfig{
		ID:            "agent1",
		TokenHash:     "sha256:secret_digest",
		PolicyProfile: "dev-standard",
	})
	if err != nil {
		t.Fatalf("json.Marshal(ClientConfig): %v", err)
	}
	got := string(raw)
	if !strings.Contains(got, `"id":"agent1"`) ||
		!strings.Contains(got, `"policy_profile":"dev-standard"`) {
		t.Fatalf("expected snake_case JSON tags, got %s", got)
	}
	if strings.Contains(got, "secret_digest") ||
		strings.Contains(got, "TokenHash") ||
		strings.Contains(got, "token_hash") {
		t.Fatalf("TokenHash leaked in ClientConfig JSON: %s", got)
	}
}
