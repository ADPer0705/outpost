package e2e_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestTier2_CLI_VersionJSONEnvelope(t *testing.T) {
	res := RunOutpostCLI(t, nil, "version", "--json")
	if res.ExitCode != 0 {
		t.Fatalf("version --json failed: code=%d stderr=%s", res.ExitCode, res.Stderr)
	}
	out := DecodeCLIJSON[map[string]string](t, res)
	if out["version"] != e2eVersion || out["commit"] != e2eCommit {
		t.Fatalf("unexpected version --json: %+v", out)
	}
}

func TestTier2_CLI_SocketPathPrecedence(t *testing.T) {
	envA := NewE2EEnv(t)
	cliEnvA := envA.BaseCLIEnv()
	// Override XDG_RUNTIME_DIR to a different dir so defaultSocketPath() != envA.SocketPath
	otherRT := filepath.Join(envA.Dir, "other-rt")
	_ = os.MkdirAll(otherRT, 0o700)
	cliEnvA["XDG_RUNTIME_DIR"] = otherRT

	// Start serve WITHOUT -s: serve must bind envA.Config.Server.AdminSocket (envA.SocketPath)
	_ = StartOutpostServe(t, cliEnvA, envA.ListenAddr, envA.SocketPath, "-c", envA.ConfigPath)

	// Subtest A: status -c <cfg> --json WITHOUT -s must resolve cfg.Server.AdminSocket
	resA := RunOutpostCLI(t, cliEnvA, "status", "-c", envA.ConfigPath, "--json")
	if resA.ExitCode != 0 {
		t.Fatalf("status without -s failed: code=%d stdout=%s stderr=%s", resA.ExitCode, resA.Stdout, resA.Stderr)
	}
	stA := DecodeCLIJSON[control.DaemonStatus](t, resA)
	if stA.SocketPath != envA.SocketPath {
		t.Fatalf("status SocketPath = %q, want %q", stA.SocketPath, envA.SocketPath)
	}

	// Subtest B: second daemon at sockB, explicit -s <sockB> overrides <cfg>
	envB := NewE2EEnv(t)
	_ = StartOutpostServe(t, envB.BaseCLIEnv(), envB.ListenAddr, envB.SocketPath, "-c", envB.ConfigPath, "-s", envB.SocketPath)

	resB := RunOutpostCLI(t, cliEnvA, "status", "-c", envA.ConfigPath, "-s", envB.SocketPath, "--json")
	if resB.ExitCode != 0 {
		t.Fatalf("status with explicit -s failed: code=%d stderr=%s", resB.ExitCode, resB.Stderr)
	}
	stB := DecodeCLIJSON[control.DaemonStatus](t, resB)
	if stB.SocketPath != envB.SocketPath {
		t.Fatalf("explicit -s status SocketPath = %q, want %q", stB.SocketPath, envB.SocketPath)
	}
}

func TestTier2_CLI_InitAndTOTPInitOverwriteGuards(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, "outpost.yaml")
	envMap := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
		"XDG_RUNTIME_DIR": filepath.Join(home, "rt"),
	}

	r1 := RunOutpostCLI(t, envMap, "init", "-c", cfgPath, "--json")
	if r1.ExitCode != 0 {
		t.Fatalf("initial init failed: %s", r1.Stderr)
	}
	oldKey, _ := os.ReadFile(filepath.Join(home, "master.key"))

	r2 := RunOutpostCLI(t, envMap, "init", "-c", cfgPath, "--json")
	if r2.ExitCode == 0 || !strings.Contains(r2.Stdout+r2.Stderr, "config already exists") {
		t.Fatalf("second init without --force should fail, got code=%d out=%s err=%s", r2.ExitCode, r2.Stdout, r2.Stderr)
	}

	r3 := RunOutpostCLI(t, envMap, "init", "-c", cfgPath, "--force", "--json")
	if r3.ExitCode != 0 {
		t.Fatalf("init --force failed: %s", r3.Stderr)
	}
	newKey, _ := os.ReadFile(filepath.Join(home, "master.key"))
	if bytes.Equal(oldKey, newKey) {
		t.Fatalf("expected init --force to rotate master.key")
	}

	// TOTP init overwrite guard
	t1 := RunOutpostCLI(t, envMap, "totp", "init", "-c", cfgPath, "--json")
	if t1.ExitCode != 0 {
		t.Fatalf("first totp init failed: %s", t1.Stderr)
	}
	sec1 := DecodeCLIJSON[map[string]string](t, t1)["secret"]

	t2 := RunOutpostCLI(t, envMap, "totp", "init", "-c", cfgPath, "--json")
	if t2.ExitCode == 0 {
		t.Fatalf("second totp init without --force should fail")
	}

	cfg, _ := config.Load(cfgPath)
	v, _ := secrets.OpenVault(cfg.Secrets.MasterKeyPath, cfg.Secrets.VaultPath)
	gotSec, _ := v.Get(hitl.VaultTOTPKey)
	if gotSec != sec1 {
		t.Fatalf("totp secret overwritten without --force: got %q want %q", gotSec, sec1)
	}

	t3 := RunOutpostCLI(t, envMap, "totp", "init", "-c", cfgPath, "--force", "--json")
	if t3.ExitCode != 0 {
		t.Fatalf("totp init --force failed: %s", t3.Stderr)
	}
}

func TestTier2_CLI_ClientAddProfileAndSecretNameBoundaries(t *testing.T) {
	env := NewE2EEnv(t)
	cliEnv := env.BaseCLIEnv()

	badProf := RunOutpostCLI(t, cliEnv, "client", "add", "bob", "--profile", "nonexistent-profile", "-c", env.ConfigPath, "--json")
	if badProf.ExitCode == 0 {
		t.Fatalf("expected client add with unknown profile to fail")
	}

	okAdd := RunOutpostCLI(t, cliEnv, "client", "add", "bob", "--profile", "dev-standard", "-c", env.ConfigPath, "--json")
	if okAdd.ExitCode != 0 {
		t.Fatalf("client add bob failed: %s", okAdd.Stderr)
	}
	dupAdd := RunOutpostCLI(t, cliEnv, "client", "add", "bob", "--profile", "dev-standard", "-c", env.ConfigPath, "--json")
	if dupAdd.ExitCode == 0 || !strings.Contains(dupAdd.Stdout, `"error"`) {
		t.Fatalf("expected duplicate client add JSON error, got code=%d stdout=%s", dupAdd.ExitCode, dupAdd.Stdout)
	}
	missRm := RunOutpostCLI(t, cliEnv, "client", "rm", "nobody", "-c", env.ConfigPath, "--json")
	if missRm.ExitCode == 0 || !strings.Contains(missRm.Stdout, `"error"`) {
		t.Fatalf("expected missing client rm JSON error, got code=%d stdout=%s", missRm.ExitCode, missRm.Stdout)
	}

	if r := RunOutpostCLI(t, cliEnv, "secret", "set", "bad/name", "val", "-c", env.ConfigPath); r.ExitCode == 0 {
		t.Fatalf("expected invalid secret name 'bad/name' to fail")
	}
	if r := RunOutpostCLI(t, cliEnv, "secret", "set", "", "val", "-c", env.ConfigPath); r.ExitCode == 0 {
		t.Fatalf("expected empty secret name to fail")
	}
	if r := RunOutpostCLIWithStdin(t, "", cliEnv, "secret", "set", "valid_key", "-c", env.ConfigPath); r.ExitCode == 0 {
		t.Fatalf("expected empty stdin secret set to fail on EOF")
	}
	if r := RunOutpostCLI(t, cliEnv, "secret", "rm", "missing_key", "-c", env.ConfigPath); r.ExitCode == 0 {
		t.Fatalf("expected removing missing secret to fail")
	}
}

func TestTier2_CLI_TOFULiveErrorVsOfflineFallback(t *testing.T) {
	// 1. Live daemon reachable, returns HTTP 400 -> must NOT fall back to offline store
	env := NewE2EEnv(t)
	rd := env.StartDaemon(t)
	cliEnv := env.BaseCLIEnv()

	resLiveErr := RunOutpostCLI(t, cliEnv, "tofu", "trust", "nonexistent__tool", "-c", env.ConfigPath, "-s", env.SocketPath, "--json")
	if resLiveErr.ExitCode == 0 || !strings.Contains(resLiveErr.Stdout, "unknown TOFU pin") {
		t.Fatalf("expected live daemon error on unknown pin, got code=%d stdout=%s stderr=%s", resLiveErr.ExitCode, resLiveErr.Stdout, resLiveErr.Stderr)
	}
	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	// 2. Offline when TOFU disabled and store_path/audit_log empty -> must fail clearly, not return empty pins
	envDisabled := NewE2EEnv(t, WithConfigMutator(func(c *config.Config) {
		c.Security.TOFU.Enabled = new(false)
		c.Security.TOFU.StorePath = ""
		c.Observability.AuditLog = ""
	}))
	resOff := RunOutpostCLI(t, envDisabled.BaseCLIEnv(), "tofu", "ls", "-c", envDisabled.ConfigPath, "-s", envDisabled.SocketPath, "--json")
	if resOff.ExitCode == 0 {
		t.Fatalf("expected offline tofu ls with TOFU disabled to fail, got exit 0: %s", resOff.Stdout)
	}
}

func TestTier2_CLI_DoctorFallbackAuditKeyAndErrorExit(t *testing.T) {
	env := NewE2EEnv(t, WithConfigMutator(func(c *config.Config) {
		c.Security.AuditSign.Enabled = new(true)
		c.Security.AuditSign.PrivateKeyPath = ""
		c.Security.AuditSign.PublicKeyPath = ""
		c.Security.Detector.Enabled = true
		c.Security.Detector.BinaryPath = filepath.Join(c.Secrets.MasterKeyPath, "missing-detector-bin")
	}))
	// Make master.key insecure (0644) and audit.key missing/0644
	if err := os.Chmod(env.MasterKeyPath, 0o644); err != nil {
		t.Fatalf("chmod master.key: %v", err)
	}
	if err := os.Chmod(env.AuditPrivPath, 0o644); err != nil {
		t.Fatalf("chmod audit.key: %v", err)
	}

	res := RunOutpostCLI(t, env.BaseCLIEnv(), "doctor", "-c", env.ConfigPath, "--json")
	if res.ExitCode == 0 {
		t.Fatalf("expected doctor to exit non-zero on insecure master_key/audit_key and missing detector")
	}
	doc := DecodeCLIJSON[struct {
		Healthy bool `json:"healthy"`
		Checks  []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"checks"`
	}](t, res)
	if doc.Healthy {
		t.Fatalf("expected doctor healthy=false")
	}
	checks := make(map[string]bool)
	for _, c := range doc.Checks {
		checks[c.Name] = c.OK
	}
	if ok, exists := checks["master_key"]; !exists || ok {
		t.Fatalf("expected master_key check false, got %+v", checks)
	}
	if ok, exists := checks["audit_key"]; !exists || ok {
		t.Fatalf("expected fallback audit_key check false for 0644, got %+v", checks)
	}
	if ok, exists := checks["detector_binary"]; !exists || ok {
		t.Fatalf("expected detector_binary check false, got %+v", checks)
	}
}

func TestTier2_CLI_AuditConfigStrictAndAuditVerifyTamper(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cliEnv := env.BaseCLIEnv()

	acNonStrict := RunOutpostCLI(t, cliEnv, "preflight", "-c", env.ConfigPath, "--json")
	if acNonStrict.ExitCode != 0 {
		t.Fatalf("preflight without --strict failed: %d", acNonStrict.ExitCode)
	}
	acJSON := DecodeCLIJSON[map[string]any](t, acNonStrict)
	if acJSON["critical"] != true {
		t.Fatalf("expected critical=true, got %+v", acJSON)
	}
	acStrict := RunOutpostCLI(t, cliEnv, "preflight", "-c", env.ConfigPath, "--strict", "--json")
	if acStrict.ExitCode == 0 {
		t.Fatalf("expected preflight --strict to fail on CRITICAL finding")
	}

	// Emit signed events, stop daemon, verify standalone, then tamper 1 byte
	mcpCli := env.NewMCPClient("default")
	mcpCli.Initialize(t, 1)
	_, _, _ = mcpCli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "a"})
	_, _, _ = mcpCli.ToolsCall(t, 3, "alpha__echo", map[string]any{"note": "b"})
	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	// Pass isolated non-existent -c path so standalone --file + --pub works without default config
	noCfg := filepath.Join(env.Dir, "nonexistent.yaml")
	verOK := RunOutpostCLI(t, cliEnv, "audit", "verify", "-c", noCfg, "--file", env.AuditLogPath, "--pub", env.AuditPubPath, "--json")
	if verOK.ExitCode != 0 {
		t.Fatalf("standalone audit verify failed: %s %s", verOK.Stdout, verOK.Stderr)
	}

	rawLog, err := os.ReadFile(env.AuditLogPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	tampered := strings.Replace(string(rawLog), `"ALLOW"`, `"DENY"`, 1)
	if tampered == string(rawLog) {
		t.Fatalf("failed to tamper audit log")
	}
	tamperedPath := filepath.Join(env.Dir, "tampered.jsonl")
	_ = os.WriteFile(tamperedPath, []byte(tampered), 0o600)

	verBad := RunOutpostCLI(t, cliEnv, "audit", "verify", "-c", noCfg, "--file", tamperedPath, "--pub", env.AuditPubPath, "--json")
	if verBad.ExitCode == 0 {
		t.Fatalf("expected tampered audit verify to fail")
	}
	verBadJSON := DecodeCLIJSON[map[string]any](t, verBad)
	if verBadJSON["valid"] != false {
		t.Fatalf("expected valid=false on tampered audit log, got %+v", verBadJSON)
	}
}

func TestTier2_CLI_ControlSocketPayloadAndParamBoundaries(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	_ = env.StartDaemon(t)

	// Verify socket dir 0700 and socket file 0600
	dirInfo, err := os.Stat(filepath.Dir(env.SocketPath))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir perm = %v (err=%v), want 0700", dirInfo.Mode().Perm(), err)
	}
	sockInfo, err := os.Stat(env.SocketPath)
	if err != nil || sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket file perm = %v (err=%v), want 0600", sockInfo.Mode().Perm(), err)
	}

	unixClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", env.SocketPath)
			},
		},
	}
	doUnix := func(method, path string, body []byte) int {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, "http://outpost.local"+path, r)
		resp, err := unixClient.Do(req)
		if err != nil {
			t.Fatalf("unix %s %s: %v", method, path, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	oversized := []byte(`{"tool":"` + strings.Repeat("a", 65*1024) + `"}`)
	if st := doUnix(http.MethodPost, "/v1/tofu/approve", oversized); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("(a) >64KiB tofu approve status = %d, want 413", st)
	}
	if st := doUnix(http.MethodPost, "/v1/tofu/approve", []byte(`{}`)); st != http.StatusBadRequest {
		t.Fatalf("(b1) empty tool tofu approve status = %d, want 400", st)
	}
	if st := doUnix(http.MethodPost, "/v1/tofu/approve", []byte(`{bad`)); st != http.StatusBadRequest {
		t.Fatalf("(b2) invalid json tofu approve status = %d, want 400", st)
	}
	if st := doUnix(http.MethodPost, "/v1/tofu/reset", []byte{}); st != http.StatusOK {
		t.Fatalf("(c) empty body tofu reset status = %d, want 200", st)
	}
	if st := doUnix(http.MethodPost, "/v1/tofu/bogus", []byte(`{}`)); st != http.StatusBadRequest {
		t.Fatalf("(d) bogus tofu action status = %d, want 400", st)
	}
	if st := doUnix(http.MethodPost, "/v1/approvals/apr_1/decide", oversized); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("(e1) >64KiB approval decide status = %d, want 413", st)
	}
	if st := doUnix(http.MethodPost, "/v1/approvals/apr_1/decide", []byte(`{bad`)); st != http.StatusBadRequest {
		t.Fatalf("(e2) bad json approval decide status = %d, want 400", st)
	}
	if st := doUnix(http.MethodGet, "/v1/audit/tail?lines=-1", nil); st != http.StatusBadRequest {
		t.Fatalf("(f1) negative lines status = %d, want 400", st)
	}
	if st := doUnix(http.MethodGet, "/v1/audit/tail?lines=abc", nil); st != http.StatusBadRequest {
		t.Fatalf("(f2) non-int lines status = %d, want 400", st)
	}
	if st := doUnix(http.MethodPost, "/v1/sessions/unknown-id/reset", nil); st != http.StatusNotFound {
		t.Fatalf("(g) unknown session reset status = %d, want 404", st)
	}
	if st := doUnix(http.MethodPost, "/v1/upstreams/alpha/bogus", nil); st != http.StatusBadRequest {
		t.Fatalf("(h) bogus upstream action status = %d, want 400", st)
	}

	// (i) Invalid strict reload returns 500 and preserves prior active config
	env.Config.Security.StrictAuditBoot = true
	env.SaveConfig()
	if st := doUnix(http.MethodPost, "/v1/reload", nil); st != http.StatusInternalServerError {
		t.Fatalf("(i) strict reload with unsandboxed stdio status = %d, want 500", st)
	}
	mcpCli := env.NewMCPClient("default")
	msg, _, st := mcpCli.Call(t, 1, "ping", nil)
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("daemon did not preserve prior config after failed reload: status=%d err=%+v", st, msg.Error)
	}
}

func TestTier2_CLI_ControlSocketStaleVsLiveAndNonSocketSafety(t *testing.T) {
	env := NewE2EEnv(t)
	cliEnv := env.BaseCLIEnv()

	// 1. Regular file at sockPath must NOT be deleted and serve must fail
	if err := os.WriteFile(env.SocketPath, []byte("keepme"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	resReg := RunOutpostCLI(t, cliEnv, "serve", "-c", env.ConfigPath, "-s", env.SocketPath)
	if resReg.ExitCode == 0 || !strings.Contains(resReg.Stderr, "not a unix socket") {
		t.Fatalf("expected non-socket failure, got code=%d stderr=%s", resReg.ExitCode, resReg.Stderr)
	}
	got, err := os.ReadFile(env.SocketPath)
	if err != nil || string(got) != "keepme" {
		t.Fatalf("regular file at socket path was modified or deleted: %q %v", string(got), err)
	}
	_ = os.Remove(env.SocketPath)

	// 2. Symlink at sockPath must NOT be deleted and serve must fail
	target := filepath.Join(env.Dir, "symlink-target")
	_ = os.WriteFile(target, []byte("safe"), 0o600)
	if err := os.Symlink(target, env.SocketPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	resSym := RunOutpostCLI(t, cliEnv, "serve", "-c", env.ConfigPath, "-s", env.SocketPath)
	if resSym.ExitCode == 0 || !strings.Contains(resSym.Stderr, "not a unix socket") {
		t.Fatalf("expected symlink non-socket failure, got code=%d stderr=%s", resSym.ExitCode, resSym.Stderr)
	}
	if _, lErr := os.Lstat(env.SocketPath); lErr != nil {
		t.Fatalf("symlink at socket path was deleted: %v", lErr)
	}
	_ = os.Remove(env.SocketPath)

	// 3. Second live serve on same socket fails without unlinking first daemon's socket
	_ = StartOutpostServe(t, cliEnv, env.ListenAddr, env.SocketPath, "-c", env.ConfigPath, "-s", env.SocketPath)
	env2 := NewE2EEnv(t)
	resLive := RunOutpostCLI(t, env2.BaseCLIEnv(), "serve", "-c", env2.ConfigPath, "-s", env.SocketPath)
	if resLive.ExitCode == 0 || !strings.Contains(resLive.Stderr, "already listening") {
		t.Fatalf("expected second live serve failure, got code=%d stderr=%s", resLive.ExitCode, resLive.Stderr)
	}
	if _, err := control.NewClient(env.SocketPath).Status(); err != nil {
		t.Fatalf("first daemon socket broken after second serve attempt: %v", err)
	}
}
