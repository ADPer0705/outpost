package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
)

func TestCredentialCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	t.Setenv("OUTPOST_TEST_CLI_SECRET", "super-secret-value")

	out, errOut, code := runCLI(t, "credential", "add", "api", "--config", cfgPath, "--env", "OUTPOST_TEST_CLI_SECRET")
	if code != 0 {
		t.Fatalf("credential add: code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out+errOut, "super-secret-value") {
		t.Fatalf("credential add leaked the secret: %q %q", out, errOut)
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Credentials["api"]; got == nil || got.Source != config.CredentialSourceEnv || got.Name != "OUTPOST_TEST_CLI_SECRET" {
		t.Fatalf("credential = %+v", got)
	}

	out, errOut, code = runCLI(t, "credential", "list", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("credential list: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "api") || !strings.Contains(out, "OUTPOST_TEST_CLI_SECRET") || !strings.Contains(out, "ok") {
		t.Fatalf("credential list = %q", out)
	}
	if strings.Contains(out, "super-secret-value") {
		t.Fatalf("credential list leaked the secret: %q", out)
	}

	if _, errOut, code := runCLI(t, "credential", "add", "file", "--config", cfgPath, "--file", "relative.json"); code != 2 {
		t.Fatalf("relative file add: code=%d stderr=%q", code, errOut)
	}

	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte("file-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "credential", "add", "file", "--config", cfgPath, "--file", secretFile); code != 0 {
		t.Fatalf("file credential add: code=%d stderr=%q", code, errOut)
	}
	out, _, _ = runCLI(t, "credential", "list", "--config", cfgPath)
	if !strings.Contains(out, secretFile) {
		t.Fatalf("credential list did not show the file path: %q", out)
	}
}

func TestCredentialRemoveRejectsReferences(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, errOut, code := runCLI(t, "credential", "add", "api", "--config", cfgPath, "--env", "OUTPOST_TEST_REMOVE"); code != 0 {
		t.Fatalf("credential add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "add", "remote", "--config", cfgPath,
		"--url", "https://example.com/mcp", "--bearer-credential", "api"); code != 0 {
		t.Fatalf("server add: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "credential", "remove", "api", "--config", cfgPath); code == 0 || !strings.Contains(errOut, "unknown credential") {
		t.Fatalf("referenced remove: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "server", "remove", "remote", "--config", cfgPath); code != 0 {
		t.Fatalf("server remove: code=%d stderr=%q", code, errOut)
	}
	if _, errOut, code := runCLI(t, "credential", "remove", "api", "--config", cfgPath); code != 0 {
		t.Fatalf("credential remove: code=%d stderr=%q", code, errOut)
	}
}
