package cli

import (
	"slices"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/secrets"
	"github.com/spf13/cobra"
)

func TestFirstArgCompletion(t *testing.T) {
	fn := firstArgCompletion(func() []string { return []string{"alpha", "beta"} })
	got, dir := fn(nil, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp || !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Fatalf("first arg completion = (%v, %v), want ([alpha beta], NoFileComp)", got, dir)
	}
	got2, dir2 := fn(nil, []string{"alpha"}, "")
	if dir2 != cobra.ShellCompDirectiveNoFileComp || got2 != nil {
		t.Fatalf("second arg completion = (%v, %v), want (nil, NoFileComp)", got2, dir2)
	}
}

func TestCompletionSortedLookups(t *testing.T) {
	ws := initTestWorkspace(t)
	t.Cleanup(func() { GlobalOpts = Options{} })
	GlobalOpts = Options{ConfigPath: ws.cfgPath}

	cfg, err := config.Load(ws.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Upstreams["zeta"] = config.UpstreamConfig{
		Transport: "streamable_http",
		URL:       "https://z.example.com/mcp",
	}
	cfg.Upstreams["alpha"] = config.UpstreamConfig{
		Transport: "streamable_http",
		URL:       "https://a.example.com/mcp",
	}
	cfg.Policies["custom"] = config.PolicyProfile{Default: "deny"}
	cfg.Auth.Clients = []config.ClientConfig{
		{ID: "client-b", TokenHash: "sha256:" + stringRepeat('a', 64), PolicyProfile: "custom"},
		{
			ID:            "client-a",
			TokenHash:     "sha256:" + stringRepeat('b', 64),
			PolicyProfile: "dev-standard",
		},
	}
	if err := config.Save(ws.cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	v, err := secrets.OpenVault(ws.keyPath, ws.vaultPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := v.Set("z_key", "v1"); err != nil {
		t.Fatalf("v.Set z_key: %v", err)
	}
	if err := v.Set("a_key", "v2"); err != nil {
		t.Fatalf("v.Set a_key: %v", err)
	}

	if got, _ := completeUpstreamNames(nil, nil, ""); !slices.Equal(
		got, []string{"alpha", "zeta"},
	) {
		t.Fatalf("completeUpstreamNames = %v", got)
	}
	if got, _ := completeClientIDs(nil, nil, ""); !slices.Equal(
		got, []string{"client-a", "client-b"},
	) {
		t.Fatalf("completeClientIDs = %v", got)
	}
	if got, _ := completePolicyNames(nil, nil, ""); !slices.Equal(
		got, []string{"custom", "dev-standard"},
	) {
		t.Fatalf("completePolicyNames = %v", got)
	}
	if got, _ := completeSecretNames(nil, nil, ""); !slices.Equal(
		got, []string{"a_key", "z_key"},
	) {
		t.Fatalf("completeSecretNames = %v", got)
	}
}

func stringRepeat(ch byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = ch
	}
	return string(b)
}
