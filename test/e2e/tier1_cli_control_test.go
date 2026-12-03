package e2e_test

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/core"
	"github.com/ADPer0705/outpost/internal/hitl"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestTier1_CLI_VersionAndInit(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, "cfg", "outpost.yaml")
	envMap := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
		"XDG_RUNTIME_DIR": filepath.Join(home, "rt"),
	}

	verRes := RunOutpostCLI(t, envMap, "version")
	if verRes.ExitCode != 0 || !strings.Contains(verRes.Stdout, e2eVersion+" ("+e2eCommit+")") {
		t.Fatalf("version failed: code=%d stdout=%q stderr=%q", verRes.ExitCode, verRes.Stdout, verRes.Stderr)
	}

	flagVerRes := RunOutpostCLI(t, envMap, "--version")
	if flagVerRes.ExitCode != 0 || !strings.Contains(flagVerRes.Stdout, "outpost version "+e2eVersion) {
		t.Fatalf("--version failed: code=%d stdout=%q", flagVerRes.ExitCode, flagVerRes.Stdout)
	}

	initRes := RunOutpostCLI(t, envMap, "init", "-c", cfgPath, "--json")
	if initRes.ExitCode != 0 {
		t.Fatalf("init --json failed: code=%d stdout=%s stderr=%s", initRes.ExitCode, initRes.Stdout, initRes.Stderr)
	}
	initJSON := DecodeCLIJSON[map[string]string](t, initRes)
	if initJSON["status"] != "initialized" || initJSON["config"] != cfgPath {
		t.Fatalf("unexpected init JSON: %+v", initJSON)
	}
	for _, key := range []string{"master_key", "vault"} {
		info, err := os.Stat(initJSON[key])
		if err != nil {
			t.Fatalf("stat %s: %v", key, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 0600", key, info.Mode().Perm())
		}
	}
	auditPriv := filepath.Join(filepath.Dir(initJSON["master_key"]), "audit.key")
	if info, err := os.Stat(auditPriv); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit.key stat/perm err=%v info=%v", err, info)
	}
	if _, err := os.Stat(initJSON["audit_pub"]); err != nil {
		t.Fatalf("stat audit.pub: %v", err)
	}
}

func TestTier1_CLI_ClientAndSecretCRUD(t *testing.T) {
	env := NewE2EEnv(t)
	cliEnv := env.BaseCLIEnv()

	addRes := RunOutpostCLI(t, cliEnv, "client", "add", "alice", "--profile", "dev-standard", "-c", env.ConfigPath, "--json")
	if addRes.ExitCode != 0 {
		t.Fatalf("client add failed: %s %s", addRes.Stdout, addRes.Stderr)
	}
	addJSON := DecodeCLIJSON[map[string]string](t, addRes)
	if addJSON["id"] != "alice" || addJSON["profile"] != "dev-standard" || !strings.HasPrefix(addJSON["token"], "op_live_") {
		t.Fatalf("unexpected client add output: %+v", addJSON)
	}
	if matched, _ := regexp.MatchString(`^op_live_[0-9a-f]{48}$`, addJSON["token"]); !matched {
		t.Fatalf("unexpected token format: %q", addJSON["token"])
	}

	loadedCfg, err := config.Load(env.ConfigPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	foundAlice := false
	for _, c := range loadedCfg.Auth.Clients {
		if c.ID == "alice" && strings.HasPrefix(c.TokenHash, "sha256:") {
			foundAlice = true
		}
	}
	if !foundAlice {
		t.Fatalf("alice sha256 hash not persisted in config: %+v", loadedCfg.Auth.Clients)
	}

	lsRes := RunOutpostCLI(t, cliEnv, "client", "ls", "-c", env.ConfigPath, "--json")
	if lsRes.ExitCode != 0 {
		t.Fatalf("client ls failed: %s", lsRes.Stderr)
	}
	lsJSON := DecodeCLIJSON[struct {
		Clients []config.ClientConfig `json:"clients"`
	}](t, lsRes)
	if len(lsJSON.Clients) < 2 {
		t.Fatalf("expected >=2 clients, got %+v", lsJSON.Clients)
	}

	rmRes := RunOutpostCLI(t, cliEnv, "client", "rm", "alice", "-c", env.ConfigPath, "--json")
	if rmRes.ExitCode != 0 {
		t.Fatalf("client rm failed: %s", rmRes.Stderr)
	}

	set1 := RunOutpostCLI(t, cliEnv, "secret", "set", "api_key", "s3cr3t", "-c", env.ConfigPath, "--json")
	if set1.ExitCode != 0 {
		t.Fatalf("secret set arg failed: %s %s", set1.Stdout, set1.Stderr)
	}
	set1JSON := DecodeCLIJSON[map[string]string](t, set1)
	if set1JSON["status"] != "stored" || set1JSON["ref"] != "secret://api_key" {
		t.Fatalf("unexpected secret set JSON: %+v", set1JSON)
	}

	set2 := RunOutpostCLIWithStdin(t, "from-stdin\r\n", cliEnv, "secret", "set", "stdin_key", "-c", env.ConfigPath, "--json")
	if set2.ExitCode != 0 {
		t.Fatalf("secret set stdin failed: %s %s", set2.Stdout, set2.Stderr)
	}

	secLs := RunOutpostCLI(t, cliEnv, "secret", "ls", "-c", env.ConfigPath, "--json")
	if secLs.ExitCode != 0 {
		t.Fatalf("secret ls failed: %s", secLs.Stderr)
	}
	if strings.Contains(secLs.Stdout, "s3cr3t") || strings.Contains(secLs.Stdout, "from-stdin") {
		t.Fatalf("secret ls leaked plaintext secret value: %s", secLs.Stdout)
	}
	secLsJSON := DecodeCLIJSON[struct {
		Secrets []string `json:"secrets"`
	}](t, secLs)
	if len(secLsJSON.Secrets) != 2 || secLsJSON.Secrets[0] != "api_key" || secLsJSON.Secrets[1] != "stdin_key" {
		t.Fatalf("secret ls = %v, want [api_key stdin_key]", secLsJSON.Secrets)
	}

	secRm := RunOutpostCLI(t, cliEnv, "secret", "rm", "api_key", "-c", env.ConfigPath, "--json")
	if secRm.ExitCode != 0 {
		t.Fatalf("secret rm failed: %s", secRm.Stderr)
	}
	v, err := secrets.OpenVault(env.MasterKeyPath, env.VaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	gotStdin, err := v.Get("stdin_key")
	if err != nil || gotStdin != "from-stdin" {
		t.Fatalf("vault Get(stdin_key) = (%q, %v), want \"from-stdin\"", gotStdin, err)
	}
}

func TestTier1_CLI_DoctorAndAuditConfig(t *testing.T) {
	env := NewE2EEnv(t)
	cliEnv := env.BaseCLIEnv()

	mcpPath := filepath.Join(env.Dir, "mcp.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"raw":{"command":"npx","env":{"API_KEY":"secret://k"}}}}`), 0o600); err != nil {
		t.Fatalf("write mcp.json: %v", err)
	}

	acRes := RunOutpostCLI(t, cliEnv, "preflight", "-c", env.ConfigPath, "--mcp-json", mcpPath, "--json")
	if acRes.ExitCode != 0 {
		t.Fatalf("preflight failed: code=%d stderr=%s", acRes.ExitCode, acRes.Stderr)
	}
	acJSON := DecodeCLIJSON[struct {
		Critical bool `json:"critical"`
		Count    int  `json:"count"`
		Findings []struct {
			Severity string `json:"severity"`
			Code     string `json:"code"`
		} `json:"findings"`
	}](t, acRes)
	foundUnproxied := false
	for _, f := range acJSON.Findings {
		if f.Code == "UNPROXIED_MCP_STDIO" && f.Severity == "HIGH" {
			foundUnproxied = true
		}
	}
	if !foundUnproxied || acJSON.Count != len(acJSON.Findings) {
		t.Fatalf("expected UNPROXIED_MCP_STDIO HIGH finding, got %+v", acJSON)
	}

	docRes := RunOutpostCLI(t, cliEnv, "doctor", "-c", env.ConfigPath, "--json")
	docJSON := DecodeCLIJSON[struct {
		Healthy bool `json:"healthy"`
		Checks  []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}](t, docRes)
	checkMap := make(map[string]bool)
	for _, c := range docJSON.Checks {
		checkMap[c.Name] = c.OK
	}
	for _, mustExist := range []string{"bwrap_binary", "config_file", "master_key", "secret_vault", "landlock_abi"} {
		if _, ok := checkMap[mustExist]; !ok {
			t.Fatalf("doctor missing check %q: %+v", mustExist, docJSON.Checks)
		}
	}
	if !checkMap["config_file"] || !checkMap["master_key"] || !checkMap["secret_vault"] {
		t.Fatalf("expected config_file/master_key/secret_vault OK, got %+v", checkMap)
	}
}

func TestTier1_CLI_PolicyCheckTOTPAndModels(t *testing.T) {
	env := NewE2EEnv(t,
		WithPolicy("strict-prof", config.PolicyProfile{
			Default: "deny",
			Rules: []config.PolicyRule{
				{Upstream: "fs", Tools: []string{"read_*"}, Action: "allow"},
				{Upstream: "fs", Tools: []string{"write_*"}, Action: "ask"},
			},
		}),
		WithClient("c1", "strict-prof"),
	)
	cliEnv := env.BaseCLIEnv()

	allowRes := RunOutpostCLI(t, cliEnv, "policy", "check", "c1", "fs", "read_file", "-c", env.ConfigPath, "--json")
	if allowRes.ExitCode != 0 {
		t.Fatalf("policy check allow failed: %s", allowRes.Stderr)
	}
	allowJSON := DecodeCLIJSON[control.PolicyCheckResponse](t, allowRes)
	if !allowJSON.Allowed || allowJSON.Action != "allow" {
		t.Fatalf("expected allow, got %+v", allowJSON)
	}

	askRes := RunOutpostCLI(t, cliEnv, "policy", "check", "c1", "fs", "write_file", "-c", env.ConfigPath, "--json")
	askJSON := DecodeCLIJSON[control.PolicyCheckResponse](t, askRes)
	if !askJSON.Allowed || askJSON.Action != "ask" {
		t.Fatalf("expected ask, got %+v", askJSON)
	}

	denyRes := RunOutpostCLI(t, cliEnv, "policy", "check", "c1", "fs", "delete_all", "-c", env.ConfigPath, "--json")
	denyJSON := DecodeCLIJSON[control.PolicyCheckResponse](t, denyRes)
	if denyJSON.Allowed || denyJSON.Action != "deny" {
		t.Fatalf("expected deny, got %+v", denyJSON)
	}

	totpRes := RunOutpostCLI(t, cliEnv, "totp", "init", "-c", env.ConfigPath, "--json")
	if totpRes.ExitCode != 0 {
		t.Fatalf("totp init failed: %s %s", totpRes.Stdout, totpRes.Stderr)
	}
	totpJSON := DecodeCLIJSON[map[string]string](t, totpRes)
	if totpJSON["status"] != "initialized" || len(totpJSON["secret"]) != 32 || !strings.HasPrefix(totpJSON["otpauth_uri"], "otpauth://totp/Outpost:admin?") {
		t.Fatalf("unexpected totp init JSON: %+v", totpJSON)
	}
	v, err := secrets.OpenVault(env.MasterKeyPath, env.VaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	gotSec, err := v.Get(hitl.VaultTOTPKey)
	if err != nil || gotSec != totpJSON["secret"] {
		t.Fatalf("vault TOTP secret mismatch: got (%q, %v), want %q", gotSec, err, totpJSON["secret"])
	}

	modelsRes := RunOutpostCLI(t, cliEnv, "models", "ls", "--json")
	if modelsRes.ExitCode != 0 {
		t.Fatalf("models ls failed: %s", modelsRes.Stderr)
	}
	modelsJSON := DecodeCLIJSON[struct {
		Models []struct {
			ID string `json:"id"`
		} `json:"models"`
	}](t, modelsRes)
	if len(modelsJSON.Models) != 2 {
		t.Fatalf("expected 2 pinned models, got %+v", modelsJSON.Models)
	}

	pullErrRes := RunOutpostCLI(t, cliEnv, "models", "pull", "nonexistent-model-xyz", "--json")
	if pullErrRes.ExitCode == 0 {
		t.Fatalf("expected models pull unknown model to fail")
	}
}

func TestTier1_CLI_ServeStatusAndUpstreamControl(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	cliEnv := env.BaseCLIEnv()
	proc := StartOutpostServe(t, cliEnv, env.ListenAddr, env.SocketPath, "-c", env.ConfigPath, "-s", env.SocketPath)

	stRes := RunOutpostCLI(t, cliEnv, "status", "-s", env.SocketPath, "--json")
	if stRes.ExitCode != 0 {
		t.Fatalf("status failed: %s", stRes.Stderr)
	}
	st := DecodeCLIJSON[control.DaemonStatus](t, stRes)
	if st.Version != e2eVersion || st.ListenAddr != env.ListenAddr || st.SocketPath != env.SocketPath {
		t.Fatalf("unexpected DaemonStatus: %+v", st)
	}

	startRes := RunOutpostCLI(t, cliEnv, "upstream", "start", "alpha", "-s", env.SocketPath, "--json")
	if startRes.ExitCode != 0 {
		t.Fatalf("upstream start failed: %s %s", startRes.Stdout, startRes.Stderr)
	}

	lsRes := RunOutpostCLI(t, cliEnv, "upstream", "ls", "-s", env.SocketPath, "--json")
	lsJSON := DecodeCLIJSON[struct {
		Upstreams []control.UpstreamStatus `json:"upstreams"`
	}](t, lsRes)
	if len(lsJSON.Upstreams) != 1 || lsJSON.Upstreams[0].State != core.StateHealthy || lsJSON.Upstreams[0].PID <= 0 {
		t.Fatalf("expected HEALTHY upstream with PID>0, got %+v", lsJSON.Upstreams)
	}
	oldPID := lsJSON.Upstreams[0].PID

	rstRes := RunOutpostCLI(t, cliEnv, "upstream", "restart", "alpha", "-s", env.SocketPath, "--json")
	if rstRes.ExitCode != 0 {
		t.Fatalf("upstream restart failed: %s", rstRes.Stderr)
	}
	lsRes2 := RunOutpostCLI(t, cliEnv, "upstream", "ls", "-s", env.SocketPath, "--json")
	lsJSON2 := DecodeCLIJSON[struct {
		Upstreams []control.UpstreamStatus `json:"upstreams"`
	}](t, lsRes2)
	if len(lsJSON2.Upstreams) != 1 || lsJSON2.Upstreams[0].State != core.StateHealthy || lsJSON2.Upstreams[0].PID == oldPID {
		t.Fatalf("expected restarted HEALTHY upstream with new PID != %d, got %+v", oldPID, lsJSON2.Upstreams)
	}

	stopRes := RunOutpostCLI(t, cliEnv, "upstream", "stop", "alpha", "-s", env.SocketPath, "--json")
	if stopRes.ExitCode != 0 {
		t.Fatalf("upstream stop failed: %s", stopRes.Stderr)
	}

	if err := proc.Stop(t); err != nil {
		t.Fatalf("outpost serve SIGTERM exit error: %v", err)
	}
	if _, err := os.Stat(env.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("admin socket %s still exists after SIGTERM", env.SocketPath)
	}
}

func TestTier1_CLI_ReloadAndSIGHUP(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	cliEnv := env.BaseCLIEnv()
	proc := StartOutpostServe(t, cliEnv, env.ListenAddr, env.SocketPath, "-c", env.ConfigPath, "-s", env.SocketPath)

	// Add c2 + reload via CLI
	c2 := env.AddClient("c2", "dev-standard")
	env.SaveConfig()
	relRes := RunOutpostCLI(t, cliEnv, "reload", "-s", env.SocketPath, "--json")
	if relRes.ExitCode != 0 {
		t.Fatalf("reload failed: %s %s", relRes.Stdout, relRes.Stderr)
	}
	relJSON := DecodeCLIJSON[map[string]string](t, relRes)
	if relJSON["status"] != "reloaded" {
		t.Fatalf("unexpected reload JSON: %+v", relJSON)
	}

	cli2 := env.NewMCPClient("c2")
	cli2.Token = c2.Token
	msg2, _, st2 := cli2.Call(t, 1, "ping", nil)
	if st2 != http.StatusOK || msg2.Error != nil {
		t.Fatalf("c2 ping after reload failed: status=%d err=%+v", st2, msg2.Error)
	}

	// Add c3 + reload via SIGHUP
	c3 := env.AddClient("c3", "dev-standard")
	env.SaveConfig()
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP failed: %v", err)
	}

	cli3 := env.NewMCPClient("c3")
	cli3.Token = c3.Token
	WaitUntil(t, 3*time.Second, "c3 authenticated after SIGHUP", func() bool {
		_, hdrs, st := cli3.Call(t, 2, "ping", nil)
		_ = hdrs
		return st == http.StatusOK
	})
}

func TestTier1_CLI_SessionAndAuditTailVerify(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cliEnv := env.BaseCLIEnv()

	mcpCli := env.NewMCPClient("default")
	_, sid := mcpCli.Initialize(t, 1)
	msg, _, st := mcpCli.ToolsCall(t, 2, "alpha__echo", map[string]any{"note": "hello"})
	if st != http.StatusOK || msg.Error != nil {
		t.Fatalf("tools/call failed: status=%d err=%+v", st, msg.Error)
	}

	// session ls
	sessLs := RunOutpostCLI(t, cliEnv, "session", "ls", "-s", env.SocketPath, "--json")
	if sessLs.ExitCode != 0 {
		t.Fatalf("session ls failed: %s", sessLs.Stderr)
	}
	sessJSON := DecodeCLIJSON[struct {
		Sessions []control.SessionView `json:"sessions"`
	}](t, sessLs)
	if len(sessJSON.Sessions) != 1 || sessJSON.Sessions[0].SessionID != sid || sessJSON.Sessions[0].State != "CLEAN" {
		t.Fatalf("unexpected sessions: %+v", sessJSON.Sessions)
	}

	// audit tail -n 5
	tailRes := RunOutpostCLI(t, cliEnv, "audit", "tail", "-n", "5", "-s", env.SocketPath, "--json")
	if tailRes.ExitCode != 0 || !strings.Contains(tailRes.Stdout, `"tool": "echo"`) {
		t.Fatalf("audit tail -n 5 failed: code=%d stdout=%s stderr=%s", tailRes.ExitCode, tailRes.Stdout, tailRes.Stderr)
	}

	// audit tail -f + SIGINT
	tailCmd := exec.Command(outpostBinPath, "audit", "tail", "-n", "0", "-f", "-s", env.SocketPath, "--json")
	var envSlice []string
	for k, v := range cliEnv {
		envSlice = append(envSlice, k+"="+v)
	}
	envSlice = append(envSlice, "PATH="+os.Getenv("PATH"))
	tailCmd.Env = envSlice
	stdoutPipe, err := tailCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := tailCmd.Start(); err != nil {
		t.Fatalf("start audit tail -f: %v", err)
	}
	lineCh := make(chan string, 8)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()

	// Give tail -f a moment to subscribe, then emit a live tool call.
	time.Sleep(100 * time.Millisecond)
	_, _, _ = mcpCli.ToolsCall(t, 3, "alpha__echo", map[string]any{"note": "live-stream"})

	deadline := time.After(3 * time.Second)
	foundLive := false
	for !foundLive {
		select {
		case line, ok := <-lineCh:
			if !ok {
				_ = tailCmd.Process.Kill()
				t.Fatalf("audit tail -f closed unexpectedly before live event")
			}
			if strings.Contains(line, `"echo"`) {
				foundLive = true
			}
		case <-deadline:
			_ = tailCmd.Process.Kill()
			t.Fatalf("timed out waiting for live audit event in tail -f")
		}
	}

	_ = tailCmd.Process.Signal(syscall.SIGINT)
	if err := tailCmd.Wait(); err != nil {
		t.Fatalf("audit tail -f did not exit 0 on SIGINT: %v", err)
	}

	// session reset
	rstRes := RunOutpostCLI(t, cliEnv, "session", "reset", sid, "-s", env.SocketPath, "--json")
	if rstRes.ExitCode != 0 {
		t.Fatalf("session reset failed: %s", rstRes.Stderr)
	}
	sessLsAfter := RunOutpostCLI(t, cliEnv, "session", "ls", "-s", env.SocketPath, "--json")
	sessJSONAfter := DecodeCLIJSON[struct {
		Sessions []control.SessionView `json:"sessions"`
	}](t, sessLsAfter)
	if len(sessJSONAfter.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after reset, got %+v", sessJSONAfter.Sessions)
	}

	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	// audit verify
	verRes := RunOutpostCLI(t, cliEnv, "audit", "verify", "-c", env.ConfigPath, "--json")
	if verRes.ExitCode != 0 {
		t.Fatalf("audit verify failed: code=%d stdout=%s stderr=%s", verRes.ExitCode, verRes.Stdout, verRes.Stderr)
	}
	verJSON := DecodeCLIJSON[struct {
		Valid          bool   `json:"valid"`
		VerifiedEvents uint64 `json:"verified_events"`
	}](t, verRes)
	if !verJSON.Valid || verJSON.VerifiedEvents < 2 {
		t.Fatalf("unexpected audit verify JSON: %+v", verJSON)
	}
}

func TestTier1_CLI_TOFULiveAndOffline(t *testing.T) {
	env := NewE2EEnv(t, WithMockStdioUpstream("alpha", "default", nil))
	rd := env.StartDaemon(t)
	cliEnv := env.BaseCLIEnv()

	mcpCli := env.NewMCPClient("default")
	mcpCli.Initialize(t, 1)
	_, _ = mcpCli.ToolsList(t, 2)

	// Live TOFU ls / revoke / trust / reset
	lsRes := RunOutpostCLI(t, cliEnv, "tofu", "ls", "-s", env.SocketPath, "--json")
	if lsRes.ExitCode != 0 {
		t.Fatalf("live tofu ls failed: %s", lsRes.Stderr)
	}
	lsJSON := DecodeCLIJSON[struct {
		Pins []control.TOFUPin `json:"pins"`
	}](t, lsRes)
	if len(lsJSON.Pins) == 0 {
		t.Fatalf("expected TOFU pins after tools/list")
	}

	revRes := RunOutpostCLI(t, cliEnv, "tofu", "revoke", "alpha__echo", "-s", env.SocketPath, "--json")
	if revRes.ExitCode != 0 {
		t.Fatalf("live tofu revoke failed: %s", revRes.Stderr)
	}
	msgBlocked, _, _ := mcpCli.ToolsCall(t, 3, "alpha__echo", map[string]any{"note": "blocked"})
	if msgBlocked.Error == nil || msgBlocked.Error.Code != core.ErrCodeTOFURugPull {
		t.Fatalf("expected -32010 after revoke, got err=%+v", msgBlocked.Error)
	}

	trRes := RunOutpostCLI(t, cliEnv, "tofu", "trust", "alpha__echo", "-s", env.SocketPath, "--json")
	if trRes.ExitCode != 0 {
		t.Fatalf("live tofu trust failed: %s", trRes.Stderr)
	}
	msgAllowed, _, _ := mcpCli.ToolsCall(t, 4, "alpha__echo", map[string]any{"note": "allowed"})
	if msgAllowed.Error != nil {
		t.Fatalf("expected call after trust to succeed, got %+v", msgAllowed.Error)
	}

	rstRes := RunOutpostCLI(t, cliEnv, "tofu", "reset", "alpha", "-s", env.SocketPath, "--json")
	if rstRes.ExitCode != 0 {
		t.Fatalf("live tofu reset failed: %s", rstRes.Stderr)
	}

	// Re-pin then stop daemon to test offline fallback
	_, _ = mcpCli.ToolsList(t, 5)
	if err := rd.Stop(); err != nil {
		t.Fatalf("daemon stop: %v", err)
	}

	offLs := RunOutpostCLI(t, cliEnv, "tofu", "ls", "-c", env.ConfigPath, "-s", env.SocketPath, "--json")
	if offLs.ExitCode != 0 {
		t.Fatalf("offline tofu ls failed: %s %s", offLs.Stdout, offLs.Stderr)
	}
	if revOff := RunOutpostCLI(t, cliEnv, "tofu", "revoke", "alpha__echo", "-c", env.ConfigPath, "-s", env.SocketPath, "--json"); revOff.ExitCode != 0 {
		t.Fatalf("offline tofu revoke failed: %s", revOff.Stderr)
	}
	if trOff := RunOutpostCLI(t, cliEnv, "tofu", "trust", "alpha__echo", "-c", env.ConfigPath, "-s", env.SocketPath, "--json"); trOff.ExitCode != 0 {
		t.Fatalf("offline tofu trust failed: %s", trOff.Stderr)
	}
	if rstOff := RunOutpostCLI(t, cliEnv, "tofu", "reset", "alpha", "-c", env.ConfigPath, "-s", env.SocketPath, "--json"); rstOff.ExitCode != 0 {
		t.Fatalf("offline tofu reset failed: %s", rstOff.Stderr)
	}
}

func TestTier1_CLI_ApprovalsApproveDenyWithTOTP(t *testing.T) {
	env := NewE2EEnv(t,
		WithMockStdioUpstream("alpha", "default", nil),
		WithPolicy("ask-del", config.PolicyProfile{
			Default: "allow",
			Rules: []config.PolicyRule{
				{Upstream: "alpha", Tools: []string{"delete_item"}, Action: "ask"},
			},
		}),
		WithClient("c1", "ask-del"),
		WithConfigMutator(func(c *config.Config) {
			c.Security.HITL.Timeout = "10s"
			c.Security.HITL.RequireTOTPForDestructive = true
		}),
	)
	cliEnv := env.BaseCLIEnv()

	totpRes := RunOutpostCLI(t, cliEnv, "totp", "init", "-c", env.ConfigPath, "--json")
	if totpRes.ExitCode != 0 {
		t.Fatalf("totp init failed: %s", totpRes.Stderr)
	}
	totpSecret := DecodeCLIJSON[map[string]string](t, totpRes)["secret"]

	_ = env.StartDaemon(t)
	mcpCli := env.NewMCPClient("c1")
	mcpCli.Initialize(t, 1)

	// 1. Trigger suspended delete_item (TIER_3_DESTRUCTIVE) and approve with valid TOTP
	type callOut struct {
		msg core.JSONRPCMessage
		st  int
	}
	ch1 := make(chan callOut, 1)
	go func() {
		m, _, s := mcpCli.ToolsCall(t, 10, "alpha__delete_item", map[string]any{"path": "/tmp/foo"})
		ch1 <- callOut{msg: m, st: s}
	}()

	var aprID1 string
	WaitUntil(t, 3*time.Second, "pending approval #1 visible", func() bool {
		lsRes := RunOutpostCLI(t, cliEnv, "approvals", "ls", "-s", env.SocketPath, "--json")
		if lsRes.ExitCode != 0 {
			return false
		}
		lsJSON := DecodeCLIJSON[struct {
			Approvals []control.PendingApprovalView `json:"approvals"`
		}](t, lsRes)
		if len(lsJSON.Approvals) == 1 && lsJSON.Approvals[0].RequiresOTP {
			aprID1 = lsJSON.Approvals[0].ID
			return true
		}
		return false
	})

	otp := GenerateTOTPCode(t, totpSecret, time.Now())
	appRes := RunOutpostCLI(t, cliEnv, "approve", aprID1, "--otp", otp, "-s", env.SocketPath, "--json")
	if appRes.ExitCode != 0 {
		t.Fatalf("approve with TOTP failed: %s %s", appRes.Stdout, appRes.Stderr)
	}
	res1 := <-ch1
	if res1.st != http.StatusOK || res1.msg.Error != nil {
		t.Fatalf("approved call failed: status=%d err=%+v", res1.st, res1.msg.Error)
	}

	// 2. Trigger second suspended call and deny via CLI
	ch2 := make(chan callOut, 1)
	go func() {
		m, _, s := mcpCli.ToolsCall(t, 11, "alpha__delete_item", map[string]any{"path": "/tmp/bar"})
		ch2 <- callOut{msg: m, st: s}
	}()

	var aprID2 string
	WaitUntil(t, 3*time.Second, "pending approval #2 visible", func() bool {
		lsRes := RunOutpostCLI(t, cliEnv, "approvals", "ls", "-s", env.SocketPath, "--json")
		if lsRes.ExitCode != 0 {
			return false
		}
		lsJSON := DecodeCLIJSON[struct {
			Approvals []control.PendingApprovalView `json:"approvals"`
		}](t, lsRes)
		if len(lsJSON.Approvals) == 1 {
			aprID2 = lsJSON.Approvals[0].ID
			return true
		}
		return false
	})

	denyRes := RunOutpostCLI(t, cliEnv, "deny", aprID2, "--reason", "nope", "-s", env.SocketPath, "--json")
	if denyRes.ExitCode != 0 {
		t.Fatalf("deny failed: %s %s", denyRes.Stdout, denyRes.Stderr)
	}
	res2 := <-ch2
	if res2.msg.Error == nil || res2.msg.Error.Code != core.ErrCodeHITLRejected || !strings.Contains(res2.msg.Error.Message, "nope") {
		t.Fatalf("denied call error = %+v, want code %d containing 'nope'", res2.msg.Error, core.ErrCodeHITLRejected)
	}
	_ = json.RawMessage{}
}

func TestTier1_CLI_SandboxShimHiddenCommand(t *testing.T) {
	okRes := RunOutpostCLI(t, nil, "__sandbox-exec", "--", "/bin/echo", "shim-ok")
	if okRes.ExitCode != 0 || okRes.Stdout != "shim-ok\n" {
		t.Fatalf("__sandbox-exec echo failed: code=%d stdout=%q stderr=%q", okRes.ExitCode, okRes.Stdout, okRes.Stderr)
	}

	errRes := RunOutpostCLI(t, nil, "__sandbox-exec")
	if errRes.ExitCode == 0 || !strings.Contains(errRes.Stderr, "outpost sandbox shim:") {
		t.Fatalf("__sandbox-exec empty args = (code=%d stderr=%q), want exit 1 with shim prefix", errRes.ExitCode, errRes.Stderr)
	}
}
