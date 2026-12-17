package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

// === Secret Command Tests ====================================================

type failingReader struct {
	err  error
	read bool
}

func (f *failingReader) Read([]byte) (int, error) {
	f.read = true
	return 0, f.err
}

func TestSecretSetLsRmCommand(t *testing.T) {
	ws := initTestWorkspace(t)

	// 1. Empty vault list renders text notice and non-null JSON slice.
	out, _, err := runCLI(t, "", "--config", ws.cfgPath, "secret", "ls")
	if err != nil || strings.TrimSpace(out) != "No secrets stored." {
		t.Fatalf("empty secret ls text: out=%q err=%v", out, err)
	}
	jsonOut, _, err := runCLI(t, "", "--config", ws.cfgPath, "--json", "secret", "ls")
	if err != nil || !strings.Contains(jsonOut, `"secrets": []`) {
		t.Fatalf("empty secret ls --json: out=%q err=%v", jsonOut, err)
	}

	// 2. Positional secret set emits warning, stores value, and formats output.
	out, errOut, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "API_KEY", "pos-val",
	)
	if err != nil {
		t.Fatalf("secret set positional text failed: %v", err)
	}
	if !strings.Contains(errOut, "warning: passing secret values as CLI arguments") {
		t.Fatalf("expected CLI arg exposure warning on stderr, got: %q", errOut)
	}
	wantOut := `Stored secret "API_KEY" (reference as secret://API_KEY)`
	if strings.TrimSpace(out) != wantOut {
		t.Fatalf("unexpected secret set text: %q", out)
	}

	jsonOut, errOut, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "secret", "set", "JSON_KEY", "json-val",
	)
	if err != nil {
		t.Fatalf("secret set positional --json failed: %v", err)
	}
	if !strings.Contains(errOut, "warning: passing secret values as CLI arguments") {
		t.Fatalf("expected stderr warning in --json mode, got: %q", errOut)
	}
	var setResp struct {
		Status string `json:"status"`
		Name   string `json:"name"`
		Ref    string `json:"ref"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &setResp); err != nil {
		t.Fatalf("unmarshal secret set JSON: %v", err)
	}
	if setResp.Status != "stored" || setResp.Name != "JSON_KEY" ||
		setResp.Ref != "secret://JSON_KEY" {
		t.Fatalf("unexpected secret set JSON payload: %+v", setResp)
	}

	// 3. Piped stdin: CRLF strip, multiline PEM, EOF, and 1 MiB bounds.
	exactLimit := strings.Repeat("a", maxSecretBytes)
	stdinCases := []struct {
		name string
		in   string
		want string
	}{
		{name: "STDIN_CRLF", in: "stdin-val\r\n", want: "stdin-val"},
		{name: "MULTILINE_PEM", in: "line1\nline2\n", want: "line1\nline2"},
		{name: "RAW_EOF", in: "raw-eof", want: "raw-eof"},
		{name: "EXACT_1MIB", in: exactLimit + "\r\n", want: exactLimit},
	}
	for _, tc := range stdinCases {
		_, _, err := runCLI(t, tc.in, "--config", ws.cfgPath, "secret", "set", tc.name)
		if err != nil {
			t.Fatalf("secret set %s failed: %v", tc.name, err)
		}
	}

	v, err := secrets.OpenVault(ws.keyPath, ws.vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for _, check := range append(
		[]struct {
			name string
			in   string
			want string
		}{
			{name: "API_KEY", want: "pos-val"},
			{name: "JSON_KEY", want: "json-val"},
		},
		stdinCases...,
	) {
		got, err := v.Get(check.name)
		if err != nil || got != check.want {
			t.Fatalf("vault.Get(%s): got len=%d err=%v (want len=%d)",
				check.name, len(got), err, len(check.want))
		}
	}

	// Oversized secrets rejected for both piped stdin and positional arg.
	tooLarge := strings.Repeat("b", maxSecretBytes+1)
	if _, _, err := runCLI(
		t, tooLarge, "--config", ws.cfgPath, "secret", "set", "TOO_BIG_STDIN",
	); err == nil || !strings.Contains(err.Error(), "exceeds 1 MiB limit") {
		t.Fatalf("expected 1 MiB stdin error, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "TOO_BIG_POS", tooLarge,
	); err == nil || !strings.Contains(err.Error(), "exceeds 1 MiB limit") {
		t.Fatalf("expected 1 MiB positional error, got: %v", err)
	}

	// 4. Validation and error paths.
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "EMPTY_POS", "",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty positional error, got: %v", err)
	}

	// Explicit empty reader verifies empty stdin rejection.
	func() {
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetIn(strings.NewReader(""))
		cmd.SetArgs([]string{"--config", ws.cfgPath, "secret", "set", "EMPTY_STDIN"})
		if err := cmd.Execute(); err == nil ||
			!strings.Contains(err.Error(), "must not be empty") {
			t.Fatalf("expected empty stdin error, got: %v", err)
		}
	}()

	if _, _, err := runCLI(
		t, "\n", "--config", ws.cfgPath, "secret", "set", "BLANK_STDIN",
	); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected newline-only stdin error, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "bad/name", "val",
	); err == nil || !strings.Contains(err.Error(), "invalid secret name") {
		t.Fatalf("expected invalid secret name error, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "__outpost_totp_secret", "x",
	); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on set, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "rm", "__outpost_totp_secret",
	); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved key error on rm, got: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "rm", "DOES_NOT_EXIST",
	); err == nil {
		t.Fatalf("expected error deleting nonexistent secret")
	}

	// Missing config fails before reading stdin on `secret set`.
	func() {
		t.Cleanup(func() { GlobalOpts = Options{} })
		missingCfg := filepath.Join(t.TempDir(), "missing.yaml")
		fr := &failingReader{err: errors.New("stdin should not be read")}
		cmd := NewRootCmd("test")
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetIn(fr)
		cmd.SetArgs([]string{"--config", missingCfg, "secret", "set", "FOO"})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected missing config error")
		}
		if fr.read {
			t.Fatalf("expected vault/config failure before reading stdin")
		}
	}()

	// Invalid arg counts across subcommands.
	for _, args := range [][]string{
		{"ls", "extra"},
		{"set"},
		{"set", "a", "b", "c"},
		{"rm"},
		{"rm", "a", "b"},
	} {
		full := append([]string{"--config", ws.cfgPath, "secret"}, args...)
		if _, _, err := runCLI(t, "", full...); err == nil {
			t.Fatalf("expected arg count error for %v", args)
		}
	}

	// 5. Reserved key filtering and deterministic sorting in `ls`.
	if err := v.Set("__outpost_totp_secret", "INTERNAL"); err != nil {
		t.Fatalf("seed reserved key: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "ZETA", "z",
	); err != nil {
		t.Fatalf("set ZETA: %v", err)
	}
	if _, _, err := runCLI(
		t, "", "--config", ws.cfgPath, "secret", "set", "ALPHA", "a",
	); err != nil {
		t.Fatalf("set ALPHA: %v", err)
	}

	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "ls")
	if err != nil {
		t.Fatalf("secret ls text failed: %v", err)
	}
	if strings.Contains(out, "__outpost_totp_secret") {
		t.Fatalf("secret ls leaked reserved key:\n%s", out)
	}
	alphaIdx := strings.Index(out, "ALPHA\t(secret://ALPHA)")
	zetaIdx := strings.Index(out, "ZETA\t(secret://ZETA)")
	if alphaIdx < 0 || zetaIdx < 0 || alphaIdx > zetaIdx {
		t.Fatalf("expected sorted ALPHA before ZETA in:\n%s", out)
	}

	jsonOut, _, err = runCLI(t, "", "--config", ws.cfgPath, "--json", "secret", "ls")
	if err != nil {
		t.Fatalf("secret ls --json failed: %v", err)
	}
	var lsResp struct {
		Secrets []string `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &lsResp); err != nil {
		t.Fatalf("unmarshal secret ls JSON: %v", err)
	}
	if slices.Contains(lsResp.Secrets, "__outpost_totp_secret") {
		t.Fatalf("secret ls JSON leaked reserved key: %v", lsResp.Secrets)
	}
	if !slices.IsSorted(lsResp.Secrets) {
		t.Fatalf("expected sorted JSON secrets, got: %v", lsResp.Secrets)
	}

	// 6. secret rm removes keys in both text and --json modes.
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "rm", "ALPHA")
	if err != nil || strings.TrimSpace(out) != `Deleted secret "ALPHA"` {
		t.Fatalf("secret rm text: out=%q err=%v", out, err)
	}
	jsonOut, _, err = runCLI(
		t, "", "--config", ws.cfgPath, "--json", "secret", "rm", "ZETA",
	)
	if err != nil {
		t.Fatalf("secret rm --json failed: %v", err)
	}
	var rmResp struct {
		Status string `json:"status"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &rmResp); err != nil {
		t.Fatalf("unmarshal secret rm JSON: %v", err)
	}
	if rmResp.Status != "deleted" || rmResp.Name != "ZETA" {
		t.Fatalf("unexpected secret rm JSON payload: %+v", rmResp)
	}
	if _, err := v.Get("ALPHA"); err == nil {
		t.Fatalf("expected ALPHA to be removed from vault")
	}

	// 7. Whitespace-padded vault paths still resolve via openConfiguredVault.
	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Secrets.MasterKeyPath = "  " + ws.keyPath + "\t"
	cfg.Secrets.VaultPath = " " + ws.vaultPath + "  "
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	out, _, err = runCLI(t, "", "--config", ws.cfgPath, "secret", "ls")
	if err != nil || !strings.Contains(out, "API_KEY") {
		t.Fatalf("whitespace config vault path failed: out=%q err=%v", out, err)
	}

	// 8. Output write failures propagate for set, ls (empty and populated), rm.
	writeErrCases := []struct {
		name string
		args []string
	}{
		{
			name: "set text",
			args: []string{"--config", ws.cfgPath, "secret", "set", "FW_T", "v"},
		},
		{
			name: "set json",
			args: []string{"--config", ws.cfgPath, "--json", "secret", "set", "FW_J", "v"},
		},
		{
			name: "ls populated text",
			args: []string{"--config", ws.cfgPath, "secret", "ls"},
		},
		{
			name: "ls populated json",
			args: []string{"--config", ws.cfgPath, "--json", "secret", "ls"},
		},
		{
			name: "rm text",
			args: []string{"--config", ws.cfgPath, "secret", "rm", "FW_T"},
		},
		{
			name: "rm json",
			args: []string{"--config", ws.cfgPath, "--json", "secret", "rm", "FW_J"},
		},
	}
	for _, tc := range writeErrCases {
		t.Run("write_error/"+tc.name, func(t *testing.T) {
			t.Cleanup(func() { GlobalOpts = Options{} })
			cmd := NewRootCmd("test")
			cmd.SetOut(failingWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err == nil {
				t.Fatalf("expected stdout write error for %s", tc.name)
			}
		})
	}

	// Empty ls write error propagates in text mode.
	emptyWS := initTestWorkspace(t)
	func() {
		t.Cleanup(func() { GlobalOpts = Options{} })
		cmd := NewRootCmd("test")
		cmd.SetOut(failingWriter{})
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--config", emptyWS.cfgPath, "secret", "ls"})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected stdout write error for empty secret ls")
		}
	}()
}

func TestReadSecretStdinAndMaskedLine(t *testing.T) {
	t.Run("masked TTY line parsing", func(t *testing.T) {
		exact := strings.Repeat("x", maxSecretBytes)
		tests := []struct {
			name    string
			in      io.Reader
			want    string
			wantErr string
			wantEOF bool
		}{
			{name: "lf", in: strings.NewReader("abc\n"), want: "abc"},
			{name: "crlf", in: strings.NewReader("abc\r\nsecond\n"), want: "abc"},
			{name: "eof with data", in: strings.NewReader("eof-val"), want: "eof-val"},
			{name: "empty eof", in: strings.NewReader(""), wantEOF: true},
			{name: "exact 1 MiB crlf", in: strings.NewReader(exact + "\r\n"), want: exact},
			{
				name:    "over 1 MiB",
				in:      strings.NewReader(strings.Repeat("x", maxSecretBytes+1) + "\n"),
				wantErr: "exceeds 1 MiB limit",
			},
			{
				name:    "reader error",
				in:      &failingReader{err: errors.New("boom")},
				wantErr: "boom",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := readMaskedTTYLine(tc.in)
				if tc.wantEOF {
					if !errors.Is(err, io.EOF) {
						t.Fatalf("expected io.EOF, got: %v", err)
					}
					return
				}
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
					}
					return
				}
				if err != nil || got != tc.want {
					t.Fatalf("got (%q, %v), want (%q, nil)", got, err, tc.want)
				}
			})
		}
	})

	t.Run("readSecretStdin error propagation and nil file guard", func(t *testing.T) {
		cmd := &cobra.Command{}
		cmd.SetOut(io.Discard)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetIn(&failingReader{err: errors.New("broken pipe")})
		if _, err := readSecretStdin(cmd); err == nil ||
			!strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("expected wrapped reader error, got: %v", err)
		}

		// A typed nil *os.File returns an EBADF read error without panicking.
		var nilFile *os.File
		cmd.SetIn(nilFile)
		if _, err := readSecretStdin(cmd); err == nil {
			t.Fatalf("expected error reading from typed nil *os.File")
		}
	})
}
