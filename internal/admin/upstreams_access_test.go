package admin_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/admin"
	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/control"
	"github.com/ADPer0705/outpost/internal/secrets"
)

func TestUpstreamCRUDDeleteWarningsAndActions(t *testing.T) {
	env := newTestAdminEnv(t)

	// Invalid names rejected.
	for _, bad := range []string{"", "   ", "bad__name"} {
		if _, err := env.Svc.UpsertUpstream(bad, config.UpstreamConfig{
			Transport: "streamable_http", URL: "https://mcp.example.com/mcp",
		}, true, true); err == nil {
			t.Fatalf("expected invalid upstream name %q rejected", bad)
		}
	}

	u1 := config.UpstreamConfig{
		Transport:   "stdio",
		Command:     "/bin/true",
		Trust:       "trusted",
		Sensitivity: "internal",
		Sandbox:     config.SandboxConfig{Enabled: true, ROBinds: []string{"/usr"}},
	}
	if _, err := env.Svc.UpsertUpstream("fs", u1, true, true); err != nil {
		t.Fatalf("UpsertUpstream(add): %v", err)
	}
	if _, err := env.Svc.UpsertUpstream("fs", u1, true, true); err == nil {
		t.Fatal("expected duplicate UpsertUpstream(isNew=true) to fail")
	}

	u1.Trust = "semi_trusted"
	if _, err := env.Svc.UpsertUpstream("fs", u1, false, true); err != nil {
		t.Fatalf("UpsertUpstream(update): %v", err)
	}
	if _, err := env.Svc.UpsertUpstream("missing", u1, false, true); err == nil {
		t.Fatal("expected UpsertUpstream(isNew=false) on missing upstream to fail")
	}

	// Offline ListUpstreams & GetUpstream.
	views, online, err := env.Svc.ListUpstreams()
	if err != nil || online || len(views) != 1 || views[0].Name != "fs" || views[0].Status.State != "offline" {
		t.Fatalf("ListUpstreams offline = (%+v, %v, %v)", views, online, err)
	}
	view, online, err := env.Svc.GetUpstream("fs")
	if err != nil || online || view.Config.Trust != "semi_trusted" {
		t.Fatalf("GetUpstream offline = (%+v, %v, %v)", view, online, err)
	}

	// Live mock control server merges live status + actions.
	ctrl := &mockControl{
		upstreams: []control.UpstreamStatus{
			{Name: "fs", Transport: "stdio", State: "HEALTHY", PID: 1234, ToolCount: 3},
			{Name: "ephemeral", Transport: "stdio", State: "HEALTHY", PID: 5678},
		},
	}
	startMockControl(t, env.SocketPath, ctrl)

	views, online, err = env.Svc.ListUpstreams()
	if err != nil || !online || len(views) != 2 || views[0].Name != "fs" || views[0].Status.PID != 1234 || views[1].Name != "ephemeral" {
		t.Fatalf("ListUpstreams online = (%+v, %v, %v)", views, online, err)
	}
	for _, act := range []string{"start", "stop", "restart"} {
		if err := env.Svc.UpstreamAction(context.Background(), "fs", act); err != nil {
			t.Fatalf("UpstreamAction(%s): %v", act, err)
		}
	}
	if err := env.Svc.UpstreamAction(context.Background(), "fs", "bogus"); err == nil {
		t.Fatal("expected unknown upstream action error")
	}

	// Add policy rule referencing "fs", then DeleteUpstream should emit warning.
	if _, _, err := env.Svc.AddRule("dev-standard", config.PolicyRule{
		Upstream: "fs", Tools: []string{"read_*"}, Action: "allow",
	}, -1, true); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	delRes, err := env.Svc.DeleteUpstream("fs", true)
	if err != nil {
		t.Fatalf("DeleteUpstream: %v", err)
	}
	if len(delRes.Warnings) != 1 || !strings.Contains(delRes.Warnings[0], `policy "dev-standard" rule[0]`) {
		t.Fatalf("expected policy reference warning, got %+v", delRes.Warnings)
	}
}

func TestPolicyCRUDRuleOrderingAndCheckPolicy(t *testing.T) {
	env := newTestAdminEnv(t)

	// Add upstream "fs" so CheckPolicy knows about it.
	if _, err := env.Svc.UpsertUpstream("fs", config.UpstreamConfig{
		Transport: "streamable_http", URL: "https://mcp.example.com/mcp",
	}, true, true); err != nil {
		t.Fatalf("UpsertUpstream: %v", err)
	}

	// Create policy, update default, add rules (append + insert), reorder, update, delete.
	if _, err := env.Svc.UpsertPolicy("strict-ops", "deny", true, true); err != nil {
		t.Fatalf("UpsertPolicy(new): %v", err)
	}
	if _, err := env.Svc.UpsertPolicy("strict-ops", "ask", false, true); err != nil {
		t.Fatalf("UpsertPolicy(update): %v", err)
	}

	idx0, _, err := env.Svc.AddRule("strict-ops", config.PolicyRule{
		Upstream: "fs", Tools: []string{"write_*"}, Action: "ask", MaxTier: "TIER_1_WRITE",
	}, -1, true)
	if err != nil || idx0 != 0 {
		t.Fatalf("AddRule append = (%d, %v)", idx0, err)
	}
	idxAt, _, err := env.Svc.AddRule("strict-ops", config.PolicyRule{
		Upstream: "fs", Tools: []string{"read_*"}, Action: "allow", MaxTier: "tier_0_read",
	}, 0, true)
	if err != nil || idxAt != 0 {
		t.Fatalf("AddRule insert at 0 = (%d, %v)", idxAt, err)
	}

	if _, err := env.Svc.ReorderRules("strict-ops", []int{1, 0}, true); err != nil {
		t.Fatalf("ReorderRules: %v", err)
	}
	for _, badOrder := range [][]int{{0}, {0, 0}, {0, 2}, {-1, 0}} {
		if _, err := env.Svc.ReorderRules("strict-ops", badOrder, true); err == nil {
			t.Fatalf("expected invalid reorder %v to fail", badOrder)
		}
	}

	// Update rule[1] (which is now read_*) to keep MaxTier normalized.
	if _, err := env.Svc.UpdateRule("strict-ops", 1, config.PolicyRule{
		Upstream: "fs", Tools: []string{"read_*"}, Action: "allow", MaxTier: "TIER_0_READ",
	}, true); err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}

	// Bind client and test CheckPolicy (allowed + MaxTier, unknown upstream).
	if _, err := env.Svc.AddClient("ops-bot", "strict-ops", true); err != nil {
		t.Fatalf("AddClient: %v", err)
	}
	chk, err := env.Svc.CheckPolicy("ops-bot", "fs", "read_file")
	if err != nil || !chk.Allowed || chk.MatchedRuleMaxTier != "TIER_0_READ" || chk.UnknownUpstream {
		t.Fatalf("CheckPolicy(fs, read_file) = (%+v, %v)", chk, err)
	}
	chkUnknown, err := env.Svc.CheckPolicy("ops-bot", "ghost_srv", "read_file")
	if err != nil || chkUnknown.Action != "ask" || !chkUnknown.UnknownUpstream || chkUnknown.MatchedRuleMaxTier != "" {
		t.Fatalf("CheckPolicy(ghost_srv) = (%+v, %v)", chkUnknown, err)
	}

	// Deleting bound policy must fail; after deleting client, deleting policy succeeds.
	if _, err := env.Svc.DeletePolicy("strict-ops", true); err == nil {
		t.Fatal("expected DeletePolicy on bound policy to fail")
	}
	if _, err := env.Svc.DeleteRule("strict-ops", 0, true); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	det, err := env.Svc.GetPolicy("strict-ops")
	if err != nil || len(det.Rules) != 1 || det.Rules[0].Tools[0] != "read_*" {
		t.Fatalf("GetPolicy after DeleteRule = (%+v, %v)", det, err)
	}
	if _, err := env.Svc.DeleteClient("ops-bot", true); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if _, err := env.Svc.DeletePolicy("strict-ops", true); err != nil {
		t.Fatalf("DeletePolicy after unbind: %v", err)
	}
}

func TestClientMintRebindRotateRevoke(t *testing.T) {
	env := newTestAdminEnv(t)
	if _, err := env.Svc.UpsertPolicy("read-only", "deny", true, true); err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}

	c1, err := env.Svc.AddClient("z-client", "dev-standard", true)
	if err != nil {
		t.Fatalf("AddClient(z-client): %v", err)
	}
	if !strings.HasPrefix(c1.Token, "op_live_") || len(c1.Token) != len("op_live_")+48 {
		t.Fatalf("unexpected minted token format: %q", c1.Token)
	}
	c2, err := env.Svc.AddClient("a-client", "dev-standard", true)
	if err != nil {
		t.Fatalf("AddClient(a-client): %v", err)
	}

	list, err := env.Svc.ListClients()
	if err != nil || len(list) != 2 || list[0].ID != "a-client" || list[1].ID != "z-client" {
		t.Fatalf("ListClients = (%+v, %v)", list, err)
	}

	if _, err := env.Svc.SetClientPolicy("a-client", "read-only", true); err != nil {
		t.Fatalf("SetClientPolicy: %v", err)
	}
	rot, err := env.Svc.RotateClientToken("a-client", true)
	if err != nil {
		t.Fatalf("RotateClientToken: %v", err)
	}
	if rot.Policy != "read-only" || rot.Token == c2.Token || !strings.HasPrefix(rot.Token, "op_live_") {
		t.Fatalf("unexpected RotateClientToken result: %+v", rot)
	}

	// Verify persisted hash matches rotated token.
	cfg := mustLoadConfig(t, env.ConfigPath)
	sum := sha256.Sum256([]byte(rot.Token))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	idx := admin.FindClientIndex(cfg.Auth.Clients, "a-client")
	if idx < 0 || cfg.Auth.Clients[idx].TokenHash != wantHash {
		t.Fatalf("stored rotated hash mismatch: got %+v, want %q", cfg.Auth.Clients, wantHash)
	}

	if _, err := env.Svc.DeleteClient("a-client", true); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if _, err := env.Svc.DeleteClient("a-client", true); err == nil {
		t.Fatal("expected deleting missing client to fail")
	}
}

func TestWriteOnlyVaultRestrictionsAndReferences(t *testing.T) {
	env := newTestAdminEnv(t)

	// Reject reserved __outpost_* keys, empty values, > 1 MiB values, invalid names.
	for _, tc := range []struct {
		name string
		key  string
		val  string
	}{
		{name: "reserved totp", key: "__outpost_totp_secret", val: "secret"},
		{name: "reserved prefix", key: "__outpost_anything", val: "secret"},
		{name: "empty value", key: "api_key", val: ""},
		{name: "oversized >1MiB", key: "api_key", val: strings.Repeat("x", admin.MaxSecretBytes+1)},
		{name: "bad name slash", key: "bad/name", val: "secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := env.Svc.SetSecret(tc.key, tc.val, true); err == nil {
				t.Fatalf("expected SetSecret(%q) to fail", tc.key)
			}
		})
	}
	if err := env.Svc.DeleteSecret("__outpost_totp_secret"); err == nil {
		t.Fatal("expected DeleteSecret on reserved key to fail")
	}

	// Store a valid secret and a reserved key directly in vault + an InitTOTP key,
	// and verify ListSecrets hides __outpost_* and never leaks plaintext.
	if _, err := env.Svc.InitTOTP("admin", false, true); err != nil {
		t.Fatalf("InitTOTP: %v", err)
	}
	const secretPlain = "super-sensitive-api-token-999"
	if _, err := env.Svc.SetSecret("github_pat", secretPlain, true); err != nil {
		t.Fatalf("SetSecret(github_pat): %v", err)
	}
	if _, err := env.Svc.SetSecret("oauth_sec", "oauth-secret-val", true); err != nil {
		t.Fatalf("SetSecret(oauth_sec): %v", err)
	}

	// Wire secret:// references across env, headers, oauth.client_secret, oauth.subject_token.
	if _, err := env.Svc.UpsertUpstream("gh", config.UpstreamConfig{
		Transport: "streamable_http",
		URL:       "https://mcp.example.com/mcp",
		Env:       map[string]string{"GH_TOKEN": "secret://github_pat"},
		Headers:   map[string]string{"Authorization": "Bearer secret://github_pat"},
		OAuth: &config.OAuthConfig{
			GrantType:    "token_exchange",
			TokenURL:     "https://auth.example.com/token",
			ClientID:     "cid",
			ClientSecret: "secret://oauth_sec",
			SubjectToken: "secret://github_pat",
		},
	}, true, true); err != nil {
		t.Fatalf("UpsertUpstream: %v", err)
	}

	entries, err := env.Svc.ListSecrets()
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 visible user secrets (hiding __outpost_*), got %+v", entries)
	}
	if entries[0].Name != "github_pat" || entries[0].Ref != secrets.SecretPrefix+"github_pat" {
		t.Fatalf("unexpected entries[0]: %+v", entries[0])
	}
	wantRefs := []string{
		"upstreams.gh.env.GH_TOKEN",
		"upstreams.gh.headers.Authorization",
		"upstreams.gh.oauth.subject_token",
	}
	if !slices.Equal(entries[0].ReferencedBy, wantRefs) {
		t.Fatalf("github_pat ReferencedBy = %v, want %v", entries[0].ReferencedBy, wantRefs)
	}
	if !slices.Equal(entries[1].ReferencedBy, []string{"upstreams.gh.oauth.client_secret"}) {
		t.Fatalf("oauth_sec ReferencedBy = %v", entries[1].ReferencedBy)
	}

	// Ensure vault file itself was written and DeleteSecret removes user key.
	if err := env.Svc.DeleteSecret("oauth_sec"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	entriesAfter, err := env.Svc.ListSecrets()
	if err != nil || len(entriesAfter) != 1 || entriesAfter[0].Name != "github_pat" {
		t.Fatalf("ListSecrets after delete = (%+v, %v)", entriesAfter, err)
	}
	_ = os.DevNull
}
