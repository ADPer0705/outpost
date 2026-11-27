package core

import "testing"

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
}

// TestJSONRPCMessageFrameClassification verifies [JSONRPCMessage.IsRequest],
// [JSONRPCMessage.IsResponse], and [JSONRPCMessage.IsNotification], including
// that a spoofed frame carrying both ID and Method is classified as a request
// rather than a response.
func TestJSONRPCMessageFrameClassification(t *testing.T) {
	req := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Method: "tools/call"}
	if !req.IsRequest() || req.IsResponse() || req.IsNotification() {
		t.Fatalf("unexpected classification for request: %+v", req)
	}

	resp := JSONRPCMessage{JSONRPC: "2.0", ID: []byte("1"), Result: []byte(`{}`)}
	if !resp.IsResponse() || resp.IsRequest() || resp.IsNotification() {
		t.Fatalf("unexpected classification for response: %+v", resp)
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
