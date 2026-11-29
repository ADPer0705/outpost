package core

import (
	"context"
	"testing"
)

// TestCanonicalizeJSON verifies [CanonicalizeJSON] equivalence across whitespace,
// key ordering, number normalization (e.g. 1.0, -0.0, 1e+2), and HTML-escaped
// unicode sequences.
func TestCanonicalizeJSON(t *testing.T) {
	in1 := []byte(`{ "z": [ 1.0, 2, -0.0, true ], "a": { "d": "hello\u003cworld\u003e", "b": 1e+2 } }`)
	in2 := []byte(`{"a":{"b":100,"d":"hello<world>"},"z":[1,2.0,0,true]}`)

	c1, err := CanonicalizeJSON(in1)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(in1): %v", err)
	}
	c2, err := CanonicalizeJSON(in2)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(in2): %v", err)
	}

	want := `{"a":{"b":100,"d":"hello<world>"},"z":[1,2,0,true]}`
	if string(c1) != want {
		t.Fatalf("c1 = %s, want %s", c1, want)
	}
	if string(c2) != want {
		t.Fatalf("c2 = %s, want %s", c2, want)
	}

	// Empty input canonicalizes to "null"; trailing data returns error.
	if empty, err := CanonicalizeJSON([]byte("   ")); err != nil || string(empty) != "null" {
		t.Fatalf("empty canonical = (%q, %v)", empty, err)
	}
	if _, err := CanonicalizeJSON([]byte(`{}{} `)); err == nil {
		t.Fatal("expected error for trailing JSON data")
	}

	// RFC 8785: UTF-16 key order puts U+10000 (surrogate 0xD800) before U+E000,
	// U+2028/U+2029 remain raw UTF-8, and int64 > 2^53 stays exact.
	edgeIn := []byte("{\"\uE000\":1,\"\U00010000\":2,\"sep\":\"\u2028\u2029\",\"big\":9007199254740993}")
	edgeGot, err := CanonicalizeJSON(edgeIn)
	if err != nil {
		t.Fatalf("CanonicalizeJSON edge: %v", err)
	}
	edgeWant := "{\"big\":9007199254740993,\"sep\":\"\u2028\u2029\",\"\U00010000\":2,\"\uE000\":1}"
	if string(edgeGot) != edgeWant {
		t.Fatalf("edge canonical = %q, want %q", string(edgeGot), edgeWant)
	}
}

// TestJSONRPCMessageFrameClassification verifies [JSONRPCMessage.IsRequest],
// [JSONRPCMessage.IsResponse], and [JSONRPCMessage.IsNotification], including
// that a spoofed frame carrying both ID and Method is classified as a request
// rather than a response, and error responses with `"id": null` classify as responses.
func TestJSONRPCMessageFrameClassification(t *testing.T) {
	req := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Method: "tools/call"}
	if !req.IsRequest() || req.IsResponse() || req.IsNotification() {
		t.Fatalf("unexpected classification for request: %+v", req)
	}

	resp := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Result: []byte(`{}`)}
	if !resp.IsResponse() || resp.IsRequest() || resp.IsNotification() {
		t.Fatalf("unexpected classification for response: %+v", resp)
	}

	nullErrResp := JSONRPCMessage{JSONRPC: "2.0", ID: []byte(" null "), Error: &JSONRPCError{Code: ErrCodeParse, Message: "parse error"}}
	if !nullErrResp.IsResponse() || nullErrResp.IsNotification() || nullErrResp.IsRequest() {
		t.Fatalf("null-id error response misclassified: resp=%v notif=%v req=%v",
			nullErrResp.IsResponse(), nullErrResp.IsNotification(), nullErrResp.IsRequest())
	}

	notif := JSONRPCMessage{JSONRPC: "2.0", Method: "notifications/tools/list_changed"}
	if !notif.IsNotification() || notif.IsRequest() || notif.IsResponse() {
		t.Fatalf("unexpected classification for notification: %+v", notif)
	}

	// Spoofed upstream frame carrying both ID and Method must classify as Request, NOT Response!
	spoof := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Method: "sampling/createMessage", Result: []byte(`{}`)}
	if spoof.IsResponse() || !spoof.IsRequest() {
		t.Fatalf("spoofed frame misclassified: IsResponse=%v IsRequest=%v", spoof.IsResponse(), spoof.IsRequest())
	}
}

func TestCoreTypesHelpers(t *testing.T) {
	if tier, ok := ParseBlastRadius("exec"); !ok || tier != Tier2Exec || tier.Rank() != 2 {
		t.Fatalf("ParseBlastRadius(exec) = (%v, %v, rank=%d)", tier, ok, tier.Rank())
	}
	if _, ok := ParseBlastRadius("unknown"); ok {
		t.Fatal("ParseBlastRadius(unknown) = ok, want false")
	}
	if BlastRadius("BOGUS").Rank() != 0 || Tier3Destructive.Rank() != 3 {
		t.Fatal("unexpected BlastRadius.Rank values")
	}

	if s := ParseSensitivity("secret"); s != SensitivitySecret || s.Rank() != 3 {
		t.Fatalf("ParseSensitivity(secret) = (%v, rank=%d)", s, s.Rank())
	}
	if s := ParseSensitivity("unknown"); s != SensitivityInternal || s.Rank() != 1 {
		t.Fatalf("ParseSensitivity(unknown) = %v, want INTERNAL", s)
	}

	if tl, ok := ParseTrustLevel("SEMI_TRUSTED"); !ok || tl != TrustSemiTrusted {
		t.Fatalf("ParseTrustLevel = (%v, %v)", tl, ok)
	}
	if _, ok := ParseTrustLevel("bogus"); ok {
		t.Fatal("ParseTrustLevel(bogus) = ok, want false")
	}

	ccEmpty := &CallContext{ClientID: "c1"}
	if got := ccEmpty.SessionKey(); got != "c1\x00default:c1" {
		t.Fatalf("SessionKey empty = %q", got)
	}
	ccWithSID := &CallContext{ClientID: "c1", SessionID: "s1"}
	if got := ccWithSID.SessionKey(); got != "c1\x00s1" {
		t.Fatalf("SessionKey = %q", got)
	}

	meta := RequestMeta{SessionID: "s1", TraceID: "t1", SpanID: "sp1", IdempotencyKey: "k1"}
	ctx := WithRequestMeta(context.Background(), meta)
	gotMeta, ok := RequestMetaFromContext(ctx)
	if !ok || gotMeta != meta {
		t.Fatalf("RequestMetaFromContext = (%+v, %v)", gotMeta, ok)
	}
	if _, ok := RequestMetaFromContext(context.Background()); ok {
		t.Fatal("expected missing RequestMeta on bare context")
	}
}
