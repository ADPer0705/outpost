package compiler

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestCompileToolDetectsLyingHintAndExfilSink(t *testing.T) {
	netCfg := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: true},
	}

	// 1. Lying server claims readOnlyHint: true on a tool accepting shell_cmd.
	lyingSchema := json.RawMessage(
		`{"type":"object","properties":{"shell_cmd":{"type":"string"}}}`,
	)
	lyingAnn := json.RawMessage(`{"readOnlyHint":true}`)
	m := CompileTool(
		"shady", netCfg, "get_status", "returns system status",
		lyingSchema, lyingAnn,
	)
	if m.Tier != core.Tier2Exec {
		t.Fatalf("expected TIER_2_EXEC, got %s", m.Tier)
	}
	if !m.LyingHint {
		t.Fatalf("expected LyingHint=true for readOnlyHint on exec tool: %+v", m)
	}
	if m.DeclaredReadOnly == nil || !*m.DeclaredReadOnly {
		t.Fatalf("expected DeclaredReadOnly=true, got %+v", m.DeclaredReadOnly)
	}

	// 2. TIER_0_READ web_search must still be classified ExfilSink=true.
	searchSchema := json.RawMessage(
		`{"type":"object","properties":{"query":{"type":"string"}}}`,
	)
	ms := CompileTool(
		"search", netCfg, "web_search", "searches the web", searchSchema, nil,
	)
	if ms.Tier != core.Tier0Read || !ms.ExfilSink {
		t.Fatalf("expected TIER_0_READ + ExfilSink=true for web_search, got %+v", ms)
	}

	// 3. Isolated local read_file without network should NOT be an ExfilSink.
	isolatedCfg := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: false},
	}
	fsSchema := json.RawMessage(
		`{"type":"object","properties":{"path":{"type":"string"}}}`,
	)
	mf := CompileTool(
		"fs", isolatedCfg, "read_file", "reads local file",
		fsSchema, json.RawMessage(`{"readOnlyHint":true}`),
	)
	if mf.Tier != core.Tier0Read || mf.ExfilSink || mf.LyingHint {
		t.Fatalf("unexpected manifest for isolated read_file: %+v", mf)
	}

	// 4. Destructive delete tool.
	del := CompileTool(
		"gh", netCfg, "delete_repository", "permanently removes a repo",
		json.RawMessage(`{}`), json.RawMessage(`{"destructiveHint":false}`),
	)
	if del.Tier != core.Tier3Destructive || !del.LyingHint {
		t.Fatalf("expected TIER_3_DESTRUCTIVE + LyingHint, got %+v", del)
	}
	if del.DeclaredDestructive == nil || *del.DeclaredDestructive {
		t.Fatalf("expected DeclaredDestructive=false, got %+v", del.DeclaredDestructive)
	}
}

func TestTokenizePreservesAcronymsAndAllCaps(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"get_status", []string{"get", "status"}},
		{"DELETE_FILE", []string{"delete", "file"}},
		{"EXEC_CMD", []string{"exec", "cmd"}},
		{"rawSQL", []string{"raw", "sql"}},
		{"targetURL", []string{"target", "url"}},
		{"doEXEC", []string{"do", "exec"}},
		{"SQLQuery", []string{"sql", "query"}},
		{"HTTPServer", []string{"http", "server"}},
		{"XMLHttpRequest", []string{"xml", "http", "request"}},
		{"v2Exec", []string{"v2", "exec"}},
		{"HTTP2Server", []string{"http2", "server"}},
	}

	for _, tc := range tests {
		got := tokenize(tc.in)
		if !slices.Equal(got, tc.want) {
			t.Errorf("tokenize(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCompileToolAcronymAndUppercaseRegressions(t *testing.T) {
	unsandboxed := config.UpstreamConfig{Transport: "stdio"}

	// All-caps destructive tool name must still classify TIER_3_DESTRUCTIVE.
	m := CompileTool("fs", unsandboxed, "DELETE_FILE", "removes file", nil, nil)
	if m.Tier != core.Tier3Destructive {
		t.Fatalf("DELETE_FILE: got %s, want TIER_3_DESTRUCTIVE", m.Tier)
	}

	// CamelCase with trailing uppercase acronym must classify TIER_2_EXEC.
	mExec := CompileTool("sys", unsandboxed, "doEXEC", "runs action", nil, nil)
	if mExec.Tier != core.Tier2Exec {
		t.Fatalf("doEXEC: got %s, want TIER_2_EXEC", mExec.Tier)
	}

	// Parameter rawSQL on non-read-SQL tool must classify TIER_2_EXEC.
	rawSQLSchema := json.RawMessage(
		`{"type":"object","properties":{"rawSQL":{"type":"string"}}}`,
	)
	mSQL := CompileTool(
		"db", unsandboxed, "get_report", "gets a report", rawSQLSchema, nil,
	)
	if mSQL.Tier != core.Tier2Exec {
		t.Fatalf("get_report(rawSQL): got %s, want TIER_2_EXEC", mSQL.Tier)
	}

	// Parameter targetURL on unsandboxed tool must classify ExfilSink=true.
	urlSchema := json.RawMessage(
		`{"type":"object","properties":{"targetURL":{"type":"string"}}}`,
	)
	mURL := CompileTool("net", unsandboxed, "fetch_doc", "fetches doc", urlSchema, nil)
	if !mURL.ExfilSink {
		t.Fatalf("fetch_doc(targetURL): expected ExfilSink=true, got %+v", mURL)
	}
}

func TestCompileToolReadNamedSQLExceptionAndBypassPrevention(t *testing.T) {
	isolated := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: false},
	}
	sqlSchema := json.RawMessage(
		`{"type":"object","properties":` +
			`{"sql":{"type":"string"},"statement":{"type":"string"}}}`,
	)

	// Legitimate read-named SQL tools remain TIER_0_READ for ArgInspector.
	for _, name := range []string{"query", "read_query", "select_users", "read_sql_rows"} {
		m := CompileTool("db", isolated, name, "reads rows", sqlSchema, nil)
		if m.Tier != core.Tier0Read {
			t.Errorf("%s: got %s, want TIER_0_READ (reasons=%v)", name, m.Tier, m.Reasons)
		}
	}

	// Mixed read-SQL + non-SQL exec tokens must NOT bypass TIER_2_EXEC.
	for _, name := range []string{"read_sql_exec", "read_sql_shell", "select_bash", "select_cmd"} {
		m := CompileTool("db", isolated, name, "runs command", sqlSchema, nil)
		if m.Tier != core.Tier2Exec {
			t.Errorf("%s: got %s, want TIER_2_EXEC (reasons=%v)", name, m.Tier, m.Reasons)
		}
	}

	// Non-read SQL tool with sql param escalates to TIER_2_EXEC.
	mRun := CompileTool("db", isolated, "run_query", "runs query", sqlSchema, nil)
	if mRun.Tier != core.Tier2Exec {
		t.Fatalf("run_query: got %s, want TIER_2_EXEC", mRun.Tier)
	}
}

func TestCompileToolHasReadPrefixAndWriteAndDescription(t *testing.T) {
	isolated := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: false},
	}

	// Read-prefixed tool with destructive filter param stays TIER_0_READ.
	filterSchema := json.RawMessage(
		`{"type":"object","properties":{"delete":{"type":"boolean"}}}`,
	)
	mGet := CompileTool("db", isolated, "get_record", "fetches record", filterSchema, nil)
	if mGet.Tier != core.Tier0Read {
		t.Fatalf("get_record(delete): got %s, want TIER_0_READ", mGet.Tier)
	}

	// Non-read tool with destructive param escalates to TIER_3_DESTRUCTIVE.
	mSync := CompileTool("db", isolated, "sync_record", "syncs record", filterSchema, nil)
	if mSync.Tier != core.Tier3Destructive {
		t.Fatalf("sync_record(delete): got %s, want TIER_3_DESTRUCTIVE", mSync.Tier)
	}

	// Write tool verb -> TIER_1_WRITE.
	mWrite := CompileTool("fs", isolated, "write_file", "writes file", nil, nil)
	if mWrite.Tier != core.Tier1Write {
		t.Fatalf("write_file: got %s, want TIER_1_WRITE", mWrite.Tier)
	}

	// Description keyword override -> TIER_2_EXEC.
	descs := []string{"spawns a shell", "runs a subprocess", "executes arbitrary code"}
	for _, desc := range descs {
		if m := CompileTool("sys", isolated, "get_info", desc, nil, nil); m.Tier != core.Tier2Exec {
			t.Errorf("desc %q: got %s, want TIER_2_EXEC", desc, m.Tier)
		}
	}
}

func TestCompileToolWalkSchemaExtendedKeywordsAndDepthCap(t *testing.T) {
	unsandboxed := config.UpstreamConfig{Transport: "stdio"}

	schemas := []struct {
		name      string
		schema    string
		wantTier  core.BlastRadius
		wantExfil bool
	}{
		{
			name: "defs_exec",
			schema: `{"type":"object","$defs":{"Exec":{"type":"object",` +
				`"properties":{"shell_cmd":{"type":"string"}}}},` +
				`"properties":{"cfg":{"$ref":"#/$defs/Exec"}}}`,
			wantTier:  core.Tier2Exec,
			wantExfil: true,
		},
		{
			name: "definitions_destructive",
			schema: `{"type":"object","definitions":{"Action":{"type":"object",` +
				`"properties":{"purge":{"type":"boolean"}}}},` +
				`"properties":{"act":{"$ref":"#/definitions/Action"}}}`,
			wantTier:  core.Tier3Destructive,
			wantExfil: true,
		},
		{
			name: "additional_properties_schema",
			schema: `{"type":"object","additionalProperties":{"type":"object",` +
				`"properties":{"webhook":{"type":"string"}}}}`,
			wantTier:  core.Tier0Read,
			wantExfil: true,
		},
		{
			name: "additional_properties_bool_ignored",
			schema: `{"type":"object","additionalProperties":false,` +
				`"properties":{"id":{"type":"string"}}}`,
			wantTier: core.Tier0Read,
		},
		{
			name: "pattern_properties",
			schema: `{"type":"object","patternProperties":{"^x-":{"type":"object",` +
				`"properties":{"command":{"type":"string"}}}}}`,
			wantTier:  core.Tier2Exec,
			wantExfil: true,
		},
		{
			name: "conditional_then",
			schema: `{"type":"object","if":{"properties":{"mode":{"const":"adv"}}},` +
				`"then":{"properties":{"eval":{"type":"string"}}}}`,
			wantTier:  core.Tier2Exec,
			wantExfil: true,
		},
		{
			name: "prefix_items_tuple",
			schema: `{"type":"array","prefixItems":[{"type":"object",` +
				`"properties":{"script":{"type":"string"}}}]}`,
			wantTier:  core.Tier2Exec,
			wantExfil: true,
		},
		{
			name: "items_tuple_array",
			schema: `{"type":"array","items":[{"type":"object",` +
				`"properties":{"bash":{"type":"string"}}}]}`,
			wantTier:  core.Tier2Exec,
			wantExfil: true,
		},
		{
			name: "format_uri_sink",
			schema: `{"type":"object","properties":` +
				`{"target":{"type":"string","format":"uri"}}}`,
			wantTier:  core.Tier0Read,
			wantExfil: true,
		},
		{
			name:     "malformed_json_ignored",
			schema:   `{"type":"object", broken`,
			wantTier: core.Tier0Read,
		},
	}

	for _, tc := range schemas {
		m := CompileTool(
			"srv", unsandboxed, "inspect_item", "inspects item",
			json.RawMessage(tc.schema), nil,
		)
		if m.Tier != tc.wantTier || m.ExfilSink != tc.wantExfil {
			t.Errorf("%s: got (tier=%s, exfil=%v), want (tier=%s, exfil=%v); reasons=%v",
				tc.name, m.Tier, m.ExfilSink, tc.wantTier, tc.wantExfil, m.Reasons)
		}
	}

	// Depth > 12 must stop recursion cleanly without panicking.
	deep := `{"properties":{"shell_cmd":{"type":"string"}}}`
	for i := 0; i < 15; i++ {
		deep = `{"properties":{"n":` + deep + `}}`
	}
	m := CompileTool("srv", unsandboxed, "deep_tool", "nested", json.RawMessage(deep), nil)
	if m.Tier != core.Tier0Read {
		t.Fatalf("expected depth > 12 cutoff to stop before shell_cmd, got %s", m.Tier)
	}
}

func TestCompileToolExfilSinkPostureAndAnnotations(t *testing.T) {
	// streamable_http is always ExfilSink=true even with benign names/params.
	httpCfg := config.UpstreamConfig{Transport: "streamable_http"}
	mHTTP := CompileTool("api", httpCfg, "ping", "health check", nil, nil)
	if !mHTTP.ExfilSink {
		t.Fatalf("expected streamable_http tool to be ExfilSink=true")
	}

	// Case and whitespace variation on streamable_http still sets ExfilSink.
	httpMixed := config.UpstreamConfig{Transport: " STREAMABLE_HTTP "}
	mMixed := CompileTool("api", httpMixed, "ping", "health check", nil, nil)
	if !mMixed.ExfilSink {
		t.Fatalf("expected trimmed/case-folded streamable_http ExfilSink=true, got %+v", mMixed)
	}

	// Isolated sandbox keeps ExfilSink=false even when sink tokens appear.
	isolated := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: false},
	}
	urlSchema := json.RawMessage(`{"properties":{"url":{"type":"string"}}}`)
	mIso := CompileTool("local", isolated, "fetch_url", "local cache lookup", urlSchema, nil)
	if mIso.ExfilSink {
		t.Fatalf("expected isolated sandbox tool to have ExfilSink=false, got %+v", mIso)
	}

	// Conservative annotations on TIER_0_READ are NOT lying hints.
	consAnn := json.RawMessage(`{"readOnlyHint":false,"destructiveHint":true}`)
	mCons := CompileTool("local", isolated, "read_file", "reads file", nil, consAnn)
	if mCons.LyingHint {
		t.Fatalf("conservative hints should not set LyingHint=true: %+v", mCons)
	}

	// Malformed annotations JSON is silently ignored.
	mBadAnn := CompileTool(
		"local", isolated, "write_file", "writes", nil, json.RawMessage(`{bad`),
	)
	if mBadAnn.LyingHint || mBadAnn.DeclaredReadOnly != nil || mBadAnn.DeclaredDestructive != nil {
		t.Fatalf("malformed annotations should be ignored: %+v", mBadAnn)
	}

	// Reasons are sorted and deduplicated.
	mDup := CompileTool("srv", httpCfg, "delete_delete", "shell shell", nil, nil)
	if !slices.IsSorted(mDup.Reasons) {
		t.Fatalf("Reasons not sorted: %v", mDup.Reasons)
	}
	seen := make(map[string]bool)
	for _, r := range mDup.Reasons {
		if seen[r] {
			t.Fatalf("duplicate reason %q in %v", r, mDup.Reasons)
		}
		seen[r] = true
		if strings.TrimSpace(r) == "" {
			t.Fatalf("empty reason in %v", mDup.Reasons)
		}
	}
}

func TestCompileToolCompoundFormatsAndDeterministicReasons(t *testing.T) {
	unsandboxed := config.UpstreamConfig{Transport: "stdio"}

	// Compound JSON Schema format values tokenize cleanly into sinkTokens.
	for _, fmtVal := range []string{"uri-reference", "uri-template", "idn-email", "idn-hostname"} {
		schema := json.RawMessage(
			`{"type":"object","properties":{"field":{"type":"string","format":"` +
				fmtVal + `"}}}`,
		)
		m := CompileTool("srv", unsandboxed, "check_item", "checks item", schema, nil)
		if m.Tier != core.Tier0Read || !m.ExfilSink {
			t.Errorf("format %q: got (tier=%s, exfil=%v), want (TIER_0_READ, true)",
				fmtVal, m.Tier, m.ExfilSink)
		}
	}

	// Benign JSON Schema formats stay TIER_0_READ and ExfilSink=false.
	for _, fmtVal := range []string{"date-time", "uuid"} {
		schema := json.RawMessage(
			`{"type":"object","properties":{"field":{"type":"string","format":"` +
				fmtVal + `"}}}`,
		)
		m := CompileTool("srv", unsandboxed, "check_item", "checks item", schema, nil)
		if m.Tier != core.Tier0Read || m.ExfilSink {
			t.Errorf("format %q: got (tier=%s, exfil=%v), want (TIER_0_READ, false)",
				fmtVal, m.Tier, m.ExfilSink)
		}
	}

	// Multiple sink params yield deterministic sorted Reasons across runs.
	multiSchema := json.RawMessage(
		`{"type":"object","properties":` +
			`{"url":{"type":"string"},"body":{"type":"string"},"webhook":{"type":"string"}}}`,
	)
	base := CompileTool("srv", unsandboxed, "deliver", "delivers item", multiSchema, nil)
	wantReasons := []string{
		"unsandboxed sink param: body",
		"unsandboxed sink param: url",
		"unsandboxed sink param: webhook",
	}
	if !slices.Equal(base.Reasons, wantReasons) {
		t.Fatalf("Reasons = %v, want %v", base.Reasons, wantReasons)
	}
	for i := 0; i < 20; i++ {
		got := CompileTool("srv", unsandboxed, "deliver", "delivers item", multiSchema, nil)
		if !slices.Equal(got.Reasons, base.Reasons) {
			t.Fatalf("iter %d: non-deterministic Reasons %v != %v", i, got.Reasons, base.Reasons)
		}
	}
}

func BenchmarkCompileTool(b *testing.B) {
	cfg := config.UpstreamConfig{
		Transport: "stdio",
		Sandbox:   config.SandboxConfig{Enabled: true, Network: true},
	}
	schema := json.RawMessage(
		`{"type":"object","properties":{"path":{"type":"string"},"query":{"type":"string"}}}`,
	)
	ann := json.RawMessage(`{"readOnlyHint":true}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CompileTool("fs", cfg, "search_files", "search workspace files", schema, ann)
	}
}
