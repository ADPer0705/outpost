package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretRedactsFormatting(t *testing.T) {
	secret := Secret("top-secret-value")
	formatted := fmt.Sprintf("%s %v %#v", secret, secret, secret)
	if strings.Contains(formatted, "top-secret-value") {
		t.Fatalf("formatting leaked the secret: %q", formatted)
	}
	if secret.Reveal() != "top-secret-value" {
		t.Fatal("Reveal did not return the value")
	}
	if secret.Empty() {
		t.Fatal("non-empty secret reported empty")
	}
	if !Secret("").Empty() {
		t.Fatal("empty secret reported non-empty")
	}
}

func TestSecretRedactsJSON(t *testing.T) {
	data, err := json.Marshal(struct {
		Value Secret `json:"value"`
	}{Secret("top-secret-value")})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("top-secret-value")) {
		t.Fatalf("JSON leaked the secret: %s", data)
	}
	if !bytes.Contains(data, []byte("[redacted]")) {
		t.Fatalf("JSON was not redacted: %s", data)
	}
}

func TestSecretRedactsSlog(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("test", "secret", Secret("top-secret-value"))
	if strings.Contains(buf.String(), "top-secret-value") {
		t.Fatalf("slog leaked the secret: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "[redacted]") {
		t.Fatalf("slog value was not redacted: %s", buf.String())
	}
}
