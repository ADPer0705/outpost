package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/credential"
)

func TestAgentManagement(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	out, errOut, code := runCLI(t, "agent", "add", "alice", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("agent add exit code = %d, stderr = %s", code, errOut)
	}
	token := outputToken(t, out)
	if out, _, code := runCLI(t, "agent", "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "alice") {
		t.Fatalf("agent list = %q, code = %d", out, code)
	} else if strings.Contains(out, token) {
		t.Fatalf("agent list leaked the raw token: %q", out)
	}

	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if len(cfg.Agents) != 1 {
		t.Fatalf("agents = %+v", cfg.Agents)
	}
	if cfg.Agents[0].TokenHash == token {
		t.Fatal("config stored the raw token")
	}
	oldHash, err := credential.ParseHash(cfg.Agents[0].TokenHash)
	if err != nil {
		t.Fatalf("parsing token hash: %v", err)
	}
	if !oldHash.Verify(token) {
		t.Fatal("stored hash does not verify the generated token")
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) {
		t.Fatal("config file contains the raw token")
	}
	cfg.Authorization.Agents = map[string]*config.AuthorizationPrincipal{
		"alice": {Allow: []config.AuthorizationRule{{Server: "*", Kinds: []string{config.AuthorizationKindTool}}}},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("saving authorization: %v", err)
	}

	out, errOut, code = runCLI(t, "agent", "rotate", "alice", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("agent rotate exit code = %d, stderr = %s", code, errOut)
	}
	newToken := outputToken(t, out)
	if newToken == token {
		t.Fatal("rotate returned the previous token")
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading rotated config: %v", err)
	}
	newHash, err := credential.ParseHash(cfg.Agents[0].TokenHash)
	if err != nil {
		t.Fatalf("parsing rotated token hash: %v", err)
	}
	if !newHash.Verify(newToken) {
		t.Fatal("rotated hash does not verify the new token")
	}
	if newHash.Verify(token) {
		t.Fatal("rotated hash still verifies the old token")
	}

	if _, errOut, code := runCLI(t, "agent", "remove", "alice", "--config", cfgPath); code != 0 {
		t.Fatalf("agent remove exit code = %d, stderr = %s", code, errOut)
	}
	cfg, err = config.Load(cfgPath, true)
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if len(cfg.Agents) != 0 {
		t.Fatalf("agents not empty after removal: %+v", cfg.Agents)
	}
	if len(cfg.Authorization.Agents) != 0 {
		t.Fatalf("agent authorization entry survived removal: %+v", cfg.Authorization.Agents)
	}
}

// outputToken extracts the one-time token from an agent add/rotate result.
func outputToken(t *testing.T, out string) string {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		if token, ok := strings.CutPrefix(line, "token: "); ok && token != "" {
			return token
		}
	}
	t.Fatalf("no token in output: %q", out)
	return ""
}
