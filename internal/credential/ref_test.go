package credential

import (
	"errors"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	valid := []string{"a", "1", "A1", "api.token-1", "file_secret"}
	for _, name := range valid {
		if !ValidName(name) {
			t.Errorf("ValidName(%q) = false", name)
		}
	}
	invalid := []string{"", "-a", ".a", "_a", "a b", "a$b", "a{b", strings.Repeat("a", MaxCredentialNameLength+1)}
	for _, name := range invalid {
		if ValidName(name) {
			t.Errorf("ValidName(%q) = true", name)
		}
	}
}

func TestRefs(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr bool
	}{
		{name: "none", input: "plain"},
		{name: "ordinary env", input: "${HOME}"},
		{name: "one", input: "${credential:api}", want: []string{"api"}},
		{name: "embedded", input: "Bearer ${credential:api}", want: []string{"api"}},
		{name: "multiple", input: "${credential:a}-${credential:b}", want: []string{"a", "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Refs(tt.input)
			if tt.wantErr && err == nil {
				t.Fatal("expected an error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Refs: %v", err)
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("Refs = %v, want %v", got, tt.want)
			}
		})
	}

	for _, input := range []string{"${credential:}", "${credential:bad name}", "${credential:missing"} {
		if _, err := Refs(input); err == nil {
			t.Errorf("Refs(%q) succeeded", input)
		}
	}
}

func TestOne(t *testing.T) {
	tests := []struct {
		input string
		name  string
		ok    bool
		err   bool
	}{
		{input: "plain"},
		{input: "${credential:api}", name: "api", ok: true},
		{input: "Bearer ${credential:api}", err: true},
		{input: "${credential:a}${credential:b}", err: true},
		{input: "${credential:}", err: true},
	}
	for _, tt := range tests {
		name, ok, err := One(tt.input)
		if (err != nil) != tt.err {
			t.Errorf("One(%q) error = %v, want error %v", tt.input, err, tt.err)
			continue
		}
		if name != tt.name || ok != tt.ok {
			t.Errorf("One(%q) = %q, %v; want %q, %v", tt.input, name, ok, tt.name, tt.ok)
		}
	}
}

func TestReplace(t *testing.T) {
	resolve := func(name string) (Secret, error) {
		switch name {
		case "a":
			return Secret("one"), nil
		case "b":
			return Secret("two"), nil
		case "bad":
			return "", errors.New("not available")
		default:
			t.Fatalf("unexpected credential %q", name)
			return "", nil
		}
	}
	got, err := Replace("x=${credential:a}; y=${credential:b}", resolve)
	if err != nil {
		t.Fatal(err)
	}
	if got != "x=one; y=two" {
		t.Fatalf("Replace = %q", got)
	}
	if _, err := Replace("${credential:bad}", resolve); err == nil || strings.Contains(err.Error(), "one") {
		t.Fatalf("Replace error = %v", err)
	}
}
