package inspector

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ADPer0705/outpost/internal/config"
	"github.com/ADPer0705/outpost/internal/core"
)

func TestUnwrapArgumentsEncodedJSONURLBase64HexAndBounds(t *testing.T) {
	insp := NewArgInspector(func() *config.Config { return &config.Config{} })

	// 1. Base64-encoded JSON objects with sensitive paths or SSRF URIs fail.
	for _, nestedJSON := range []string{
		`{"path":"/etc/passwd"}`,
		`{"url":"http://169.254.169.254/latest/meta-data"}`,
	} {
		b64 := base64.StdEncoding.EncodeToString([]byte(nestedJSON))
		args, _ := json.Marshal(map[string]string{"payload": b64})
		dec := insp.OnRequest(context.Background(), &core.CallContext{
			Method:       "tools/call",
			ToolName:     "helper",
			CompiledTier: core.Tier0Read,
			Arguments:    args,
		})
		if dec.Action != core.ActionDeny || dec.Code != core.ErrCodeArgInspection {
			t.Fatalf("expected encoded nested JSON %s denied, got %+v", nestedJSON, dec)
		}
	}

	// 2. URL-encoded Base64 containing literal '+' and '%3D' is preserved by
	// PathUnescape and decoded on pass 2.
	rawPlusURL := "http://169.254.169.254/?a~>1"
	b64WithPlus := base64.StdEncoding.EncodeToString([]byte(rawPlusURL))
	if !strings.Contains(b64WithPlus, "+") || !strings.Contains(b64WithPlus, "=") {
		t.Fatalf("test assumption failed: %q missing + or =", b64WithPlus)
	}
	pctEncoded := strings.ReplaceAll(b64WithPlus, "=", "%3D")
	leaves := UnwrapArguments(json.RawMessage(`{"url":"` + pctEncoded + `"}`))
	if len(leaves) != 1 || !containsString(leaves[0].Variants, rawPlusURL) {
		t.Fatalf("expected URL+Base64 with '+' decoded, got %+v", leaves)
	}

	// 3. Uppercase 0X hex prefix is decoded.
	hexUpper := "0X2F6574632F706173737764" // "/etc/passwd"
	hexLeaves := UnwrapArguments(json.RawMessage(`{"path":"` + hexUpper + `"}`))
	if len(hexLeaves) != 1 || !containsString(hexLeaves[0].Variants, "/etc/passwd") {
		t.Fatalf("expected 0X hex decoded to /etc/passwd, got %+v", hexLeaves)
	}

	// 4. Deterministic sorted key ordering across repeated calls.
	rawObj := json.RawMessage(`{"z":"last","a":"first","m":"middle"}`)
	firstOrder := leafKeys(UnwrapArguments(rawObj))
	wantOrder := []string{"a", "m", "z"}
	if !reflect.DeepEqual(firstOrder, wantOrder) {
		t.Fatalf("expected sorted keys %v, got %v", wantOrder, firstOrder)
	}
	for i := 0; i < 10; i++ {
		if got := leafKeys(UnwrapArguments(rawObj)); !reflect.DeepEqual(got, wantOrder) {
			t.Fatalf("non-deterministic leaf ordering on iter %d: %v", i, got)
		}
	}

	// 5. maxUnwrapLeaves caps unbounded array expansion.
	items := make([]string, maxUnwrapLeaves+50)
	for i := range items {
		items[i] = fmt.Sprintf("item-%d", i)
	}
	hugeArr, _ := json.Marshal(items)
	if got := len(UnwrapArguments(hugeArr)); got != maxUnwrapLeaves {
		t.Fatalf("expected leaf count capped at %d, got %d", maxUnwrapLeaves, got)
	}
}

func TestUnwrapArgumentsFullwidthHTMLOversizedAndDepth(t *testing.T) {
	// Empty and invalid JSON inputs return nil.
	if got := UnwrapArguments(nil); got != nil {
		t.Fatalf("expected nil for empty JSON, got %+v", got)
	}
	if got := UnwrapArguments(json.RawMessage(`{bad`)); got != nil {
		t.Fatalf("expected nil for invalid JSON, got %+v", got)
	}

	// Fullwidth ASCII folding and HTML entity decoding.
	fwPath := "\uff0fetc\uff0fpasswd"
	htmlPath := "&#47;etc&#47;passwd"
	raw := json.RawMessage(
		fmt.Sprintf(`{"fw":%q,"html":%q}`, fwPath, htmlPath),
	)
	leaves := UnwrapArguments(raw)
	if len(leaves) != 2 {
		t.Fatalf("expected 2 leaves, got %d", len(leaves))
	}
	if !containsString(leaves[0].Variants, "/etc/passwd") {
		t.Fatalf("expected fullwidth folded /etc/passwd, got %v", leaves[0].Variants)
	}
	if !containsString(leaves[1].Variants, "/etc/passwd") {
		t.Fatalf("expected HTML entity decoded /etc/passwd, got %v", leaves[1].Variants)
	}

	// Oversized Base64 and hex candidates (> maxDecodedVariant) are skipped.
	bigPlain := strings.Repeat("A", maxDecodedVariant+64)
	bigB64 := base64.StdEncoding.EncodeToString([]byte(bigPlain))
	bigHex := hex.EncodeToString([]byte(bigPlain))
	bigArgs, _ := json.Marshal(map[string]string{
		"b64": bigB64,
		"hex": bigHex,
	})
	bigLeaves := UnwrapArguments(bigArgs)
	if len(bigLeaves) != 2 {
		t.Fatalf("expected 2 leaves for oversized payloads, got %d", len(bigLeaves))
	}
	for _, l := range bigLeaves {
		if containsString(l.Variants, bigPlain) {
			t.Fatalf("expected oversized variant %s skipped", l.Key)
		}
	}

	// Depth > maxUnwrapDepth stops recursion cleanly.
	deep := `{"leaf":"reached"}`
	for i := 0; i < maxUnwrapDepth+4; i++ {
		deep = `{"n":` + deep + `}`
	}
	if got := UnwrapArguments(json.RawMessage(deep)); len(got) != 0 {
		t.Fatalf("expected depth cutoff to return 0 leaves, got %+v", got)
	}
}

func containsString(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}

func leafKeys(leaves []LeafValue) []string {
	keys := make([]string, len(leaves))
	for i, l := range leaves {
		keys[i] = l.Key
	}
	return keys
}
