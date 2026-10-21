package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// e2eInjectionMarker is recognized by the fake classifier. The echo server
// uses the same literal in its poisoned fixture.
const e2eInjectionMarker = "OUTPOST_E2E_INJECTION"

// startFakeDetector runs a local TEI-compatible classifier for e2e tests. It
// implements exactly the surface Outpost probes and calls, without a model.
func startFakeDetector(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model_id":"outpost/fake-prompt-injection","model_sha":"e2e","model_type":{"classifier":{"id2label":{"0":"SAFE","1":"INJECTION"}}}}`))
		case "/predict":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Inputs [][]string `json:"inputs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out := make([][]map[string]any, len(req.Inputs))
			for i, input := range req.Inputs {
				label, score := "SAFE", 0.01
				if strings.Contains(strings.Join(input, "\n"), e2eInjectionMarker) {
					label, score = "INJECTION", 0.99
				}
				out[i] = []map[string]any{{"label": label, "score": score}}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
