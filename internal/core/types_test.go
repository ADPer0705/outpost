package core

import (
	"context"
	"testing"
)

// TestJSONRPCMessageFrameClassification verifies [JSONRPCMessage.IsRequest],
// [JSONRPCMessage.IsResponse], and [JSONRPCMessage.IsNotification], including
// spoofed frames carrying both ID and Method, `"id": null` error responses,
// whitespace-only result payloads, and nil receivers.
func TestJSONRPCMessageFrameClassification(t *testing.T) {
	req := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Method: "tools/call"}
	if !req.IsRequest() || req.IsResponse() || req.IsNotification() {
		t.Fatalf("unexpected classification for request: %+v", req)
	}

	resp := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Result: []byte(`{}`)}
	if !resp.IsResponse() || resp.IsRequest() || resp.IsNotification() {
		t.Fatalf("unexpected classification for response: %+v", resp)
	}

	nullErrResp := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      []byte(" null "),
		Error:   &JSONRPCError{Code: ErrCodeParse, Message: "parse error"},
	}
	if !nullErrResp.IsResponse() || nullErrResp.IsNotification() || nullErrResp.IsRequest() {
		t.Fatalf(
			"null-id error response misclassified: resp=%v notif=%v req=%v",
			nullErrResp.IsResponse(),
			nullErrResp.IsNotification(),
			nullErrResp.IsRequest(),
		)
	}

	notif := JSONRPCMessage{JSONRPC: "2.0", Method: "notifications/tools/list_changed"}
	if !notif.IsNotification() || notif.IsRequest() || notif.IsResponse() {
		t.Fatalf("unexpected classification for notification: %+v", notif)
	}

	// Spoofed frame carrying both ID and Method must classify as Request.
	spoof := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      []byte("1"),
		Method:  "sampling/createMessage",
		Result:  []byte(`{}`),
	}
	if spoof.IsResponse() || !spoof.IsRequest() {
		t.Fatalf(
			"spoofed frame misclassified: IsResponse=%v IsRequest=%v",
			spoof.IsResponse(),
			spoof.IsRequest(),
		)
	}

	blankResult := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Result: []byte("   \n")}
	if blankResult.IsResponse() || blankResult.IsRequest() || blankResult.IsNotification() {
		t.Fatalf("whitespace-only Result misclassified as response: %+v", blankResult)
	}

	var nilMsg *JSONRPCMessage
	if nilMsg.IsRequest() || nilMsg.IsResponse() || nilMsg.IsNotification() {
		t.Fatal("nil JSONRPCMessage methods must return false")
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

	var nilCC *CallContext
	if got := nilCC.SessionKey(); got != "" {
		t.Fatalf("nil CallContext.SessionKey = %q, want empty", got)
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
	//lint:ignore SA1012 intentionally testing nil context safety
	nilCtx := WithRequestMeta(nil, meta)
	gotNilMeta, ok := RequestMetaFromContext(nilCtx)
	if !ok || gotNilMeta != meta {
		t.Fatalf("WithRequestMeta(nil) = (%+v, %v)", gotNilMeta, ok)
	}
	//lint:ignore SA1012 intentionally testing nil context safety
	if _, ok := RequestMetaFromContext(nil); ok {
		t.Fatal("expected missing RequestMeta on nil context")
	}
}
