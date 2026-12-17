package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/detector"
)

// === Model Subcommand Tests ==================================================

func TestModelLsCommand(t *testing.T) {
	t.Run("empty_and_populated_default_cache", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		cacheDir := t.TempDir()
		t.Setenv("XDG_CACHE_HOME", cacheDir)

		out, _, err := runCLI(t, "", "model", "ls")
		if err != nil {
			t.Fatalf("model ls failed: %v", err)
		}
		if !strings.Contains(out, detector.DefaultModel) ||
			!strings.Contains(out, "status=not installed") ||
			strings.Contains(out, "dir=") {
			t.Fatalf("unexpected empty model ls text output:\n%s", out)
		}

		jsonOut, _, err := runCLI(t, "", "--json", "model", "ls")
		if err != nil {
			t.Fatalf("model ls --json failed: %v", err)
		}
		var payload struct {
			Models []modelStatus `json:"models"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
			t.Fatalf("unmarshal model ls JSON: %v", err)
		}
		if len(payload.Models) != 1 ||
			payload.Models[0].Installed ||
			payload.Models[0].Dir != "" ||
			len(payload.Models[0].Files) == 0 {
			t.Fatalf("unexpected empty model ls JSON payload: %+v", payload)
		}

		modelDir := populateFakeModelDir(
			t,
			filepath.Join(
				cacheDir,
				"outpost",
				"models",
				detector.DefaultModel,
				detector.ModelRevision,
			),
		)

		out, _, err = runCLI(t, "", "model", "ls")
		if err != nil ||
			!strings.Contains(out, "status=installed") ||
			!strings.Contains(out, "dir="+modelDir) {
			t.Fatalf("expected installed model ls text, out=%q err=%v", out, err)
		}

		jsonOut, _, err = runCLI(t, "", "--json", "model", "ls")
		if err != nil {
			t.Fatalf("model ls --json installed failed: %v", err)
		}
		payload.Models = nil
		if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
			t.Fatalf("unmarshal installed model ls JSON: %v", err)
		}
		if len(payload.Models) != 1 ||
			!payload.Models[0].Installed ||
			payload.Models[0].Dir != modelDir {
			t.Fatalf("unexpected installed model ls JSON: %+v", payload)
		}
	})

	t.Run("configured_model_dir_precedence", func(t *testing.T) {
		ws := initTestWorkspace(t)
		cacheDir := t.TempDir()
		t.Setenv("XDG_CACHE_HOME", cacheDir)

		// Populate default cache to verify configured model_dir takes priority.
		populateFakeModelDir(
			t,
			filepath.Join(
				cacheDir,
				"outpost",
				"models",
				detector.DefaultModel,
				detector.ModelRevision,
			),
		)
		customDir := populateFakeModelDir(t, filepath.Join(t.TempDir(), "custom"))

		cfg, err := config.Load(ws.cfgPath)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		cfg.Security.Detector.ModelDir = customDir
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save custom dir: %v", err)
		}

		jsonOut, _, err := runCLI(
			t,
			"",
			"--config",
			ws.cfgPath,
			"--json",
			"model",
			"ls",
		)
		if err != nil {
			t.Fatalf("model ls custom dir failed: %v", err)
		}
		var payload struct {
			Models []modelStatus `json:"models"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
			t.Fatalf("unmarshal JSON: %v", err)
		}
		if len(payload.Models) != 1 ||
			!payload.Models[0].Installed ||
			payload.Models[0].Dir != customDir {
			t.Fatalf("expected custom model dir %q, got %+v", customDir, payload)
		}

		// Missing configured model_dir must report not installed even when the
		// default cache contains weights.
		cfg.Security.Detector.ModelDir = filepath.Join(t.TempDir(), "missing")
		if err := config.Save(ws.cfgPath, cfg); err != nil {
			t.Fatalf("config.Save missing dir: %v", err)
		}
		out, _, err := runCLI(t, "", "--config", ws.cfgPath, "model", "ls")
		if err != nil || !strings.Contains(out, "status=not installed") {
			t.Fatalf(
				"expected not installed when configured model_dir missing: "+
					"out=%q err=%v",
				out,
				err,
			)
		}
	})

	t.Run("config_validation_and_error_cases", func(t *testing.T) {
		cfgHome := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", cfgHome)
		t.Setenv("XDG_CACHE_HOME", t.TempDir())

		if _, _, err := runCLI(t, "", "model", "ls", "extra"); err == nil {
			t.Fatal("expected positional argument error for model ls")
		}

		missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
		if _, _, err := runCLI(
			t,
			"",
			"--config",
			missingCfg,
			"model",
			"ls",
		); err == nil {
			t.Fatal("expected explicit missing --config error")
		}

		badCfg := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(badCfg, []byte(":::invalid_yaml\n"), 0o600); err != nil {
			t.Fatalf("WriteFile bad.yaml: %v", err)
		}
		if _, _, err := runCLI(t, "", "--config", badCfg, "model", "ls"); err == nil {
			t.Fatal("expected malformed YAML config error")
		}

		// Malformed default config without --config must also fail cleanly.
		defaultOutpostDir := filepath.Join(cfgHome, "outpost")
		if err := os.MkdirAll(defaultOutpostDir, 0o700); err != nil {
			t.Fatalf("MkdirAll default config dir: %v", err)
		}
		defaultCfg := filepath.Join(defaultOutpostDir, "outpost.yaml")
		if err := os.WriteFile(defaultCfg, []byte(":::invalid_yaml\n"), 0o600); err != nil {
			t.Fatalf("WriteFile default outpost.yaml: %v", err)
		}
		if _, _, err := runCLI(t, "", "model", "ls"); err == nil {
			t.Fatal("expected malformed default config error without --config")
		}
		_ = os.Remove(defaultCfg)

		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--json", "model", "ls"})
		if err := cmd.Execute(); err == nil ||
			!strings.Contains(err.Error(), "boom write") {
			t.Fatalf("expected JSON write error propagation, got %v", err)
		}
	})
}

func TestModelPullCommand(t *testing.T) {
	t.Run("text_progress_deduplicated_and_json", func(t *testing.T) {
		prev := pullModel
		t.Cleanup(func() { pullModel = prev })

		m := detector.PinnedModel()
		targetDir := filepath.Join(t.TempDir(), "models")
		pullModel = func(
			ctx context.Context,
			progress func(file string, written, total int64),
		) (detector.Resolved, error) {
			if ctx == nil {
				return detector.Resolved{}, errors.New("nil context")
			}
			if progress != nil {
				progress(detector.WeightsFileName, 5, 10)
				progress(detector.WeightsFileName, 10, 10)
				progress(detector.WeightsFileName, 10, 10)
			}
			return detector.Resolved{Model: m, Dir: targetDir}, nil
		}

		out, _, err := runCLI(t, "", "model", "pull")
		if err != nil {
			t.Fatalf("model pull text failed: %v", err)
		}
		dlLine := "Downloaded " + detector.WeightsFileName + " (10 bytes)"
		if got := strings.Count(out, dlLine); got != 1 {
			t.Fatalf("expected %q once, got %d in:\n%s", dlLine, got, out)
		}
		wantInstalled := "Verified and installed " + m.ID + " in " + targetDir
		if !strings.Contains(out, wantInstalled) {
			t.Fatalf("missing %q in output:\n%s", wantInstalled, out)
		}

		jsonOut, _, err := runCLI(t, "", "--json", "model", "pull")
		if err != nil {
			t.Fatalf("model pull --json failed: %v", err)
		}
		if strings.Contains(jsonOut, "Downloaded ") {
			t.Fatalf("expected --json to suppress progress lines, got:\n%s", jsonOut)
		}
		var payload map[string]string
		if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
			t.Fatalf("unmarshal pull JSON: %v", err)
		}
		if payload["status"] != "ready" ||
			payload["model"] != m.ID ||
			payload["dir"] != targetDir {
			t.Fatalf("unexpected pull JSON payload: %+v", payload)
		}
	})

	t.Run("error_cancellation_and_write_failure", func(t *testing.T) {
		if _, _, err := runCLI(t, "", "model", "pull", "extra"); err == nil {
			t.Fatal("expected positional argument error for model pull")
		}

		prev := pullModel
		t.Cleanup(func() { pullModel = prev })

		pullModel = func(
			context.Context,
			func(string, int64, int64),
		) (detector.Resolved, error) {
			return detector.Resolved{}, errors.New("network timeout")
		}
		if _, _, err := runCLI(t, "", "model", "pull"); err == nil ||
			!strings.Contains(err.Error(), "network timeout") {
			t.Fatalf("expected pull error propagation, got %v", err)
		}

		var sawCancelled bool
		pullModel = func(
			ctx context.Context,
			_ func(string, int64, int64),
		) (detector.Resolved, error) {
			sawCancelled = ctx.Err() != nil
			return detector.Resolved{}, ctx.Err()
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := runCLIContext(t, ctx, "", "model", "pull"); !sawCancelled ||
			!errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancelled context propagation, got %v", err)
		}

		m := detector.PinnedModel()
		pullModel = func(
			context.Context,
			func(string, int64, int64),
		) (detector.Resolved, error) {
			return detector.Resolved{Model: m, Dir: "/tmp/models"}, nil
		}
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--json", "model", "pull"})
		if err := cmd.Execute(); err == nil ||
			!strings.Contains(err.Error(), "boom write") {
			t.Fatalf("expected JSON write error propagation, got %v", err)
		}
	})
}

func populateFakeModelDir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll %s: %v", dir, err)
	}
	for _, f := range detector.PinnedModel().Files {
		p := filepath.Join(dir, f.LocalName)
		if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", p, err)
		}
	}
	return dir
}
