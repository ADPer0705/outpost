package core

import "testing"

// TestCanonicalizeJSON verifies [CanonicalizeJSON] equivalence across
// whitespace, key ordering, number normalization (1.0, -0.0, exponents),
// control-character escaping, large integers, and HTML-escaped unicode.
func TestCanonicalizeJSON(t *testing.T) {
	in1 := []byte(
		`{ "z": [ 1.0, 2, -0.0, true ], "a": { "d": "hello\u003cworld\u003e", "b": 1e+2 } }`,
	)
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

	// RFC 8785: UTF-16 key order puts U+10000 (surrogate 0xD800) before
	// U+E000, U+2028/U+2029 remain raw UTF-8, and int64 > 2^53 stays exact.
	edgeIn := []byte(
		"{\"\uE000\":1,\"\U00010000\":2,\"sep\":\"\u2028\u2029\",\"big\":9007199254740993}",
	)
	edgeGot, err := CanonicalizeJSON(edgeIn)
	if err != nil {
		t.Fatalf("CanonicalizeJSON edge: %v", err)
	}
	edgeWant := "{\"big\":9007199254740993,\"sep\":\"\u2028\u2029\",\"\U00010000\":2,\"\uE000\":1}"
	if string(edgeGot) != edgeWant {
		t.Fatalf("edge canonical = %q, want %q", string(edgeGot), edgeWant)
	}

	// Control characters, exponential notation, -0.0, and negative int64.
	ctrlIn := []byte(
		`{"c":"\b\t\n\f\r\u0000\u001f","n":[-0.0,1e-7,1e+21,1e+05,-9007199254740993]}`,
	)
	ctrlGot, err := CanonicalizeJSON(ctrlIn)
	if err != nil {
		t.Fatalf("CanonicalizeJSON control/exponent: %v", err)
	}
	ctrlWant := `{"c":"\b\t\n\f\r\u0000\u001f","n":[0,1e-7,1e+21,100000,-9007199254740993]}`
	if string(ctrlGot) != ctrlWant {
		t.Fatalf("control/exponent canonical = %s, want %s", ctrlGot, ctrlWant)
	}
}
