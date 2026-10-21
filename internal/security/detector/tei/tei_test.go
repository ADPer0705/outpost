package tei

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ADPer0705/outpost/internal/security"
)

func infoBody(modelType string) string {
	return `{"model_id":"test/model","model_sha":"abc123","model_type":` + modelType + `}`
}

const classifierType = `{"classifier":{"id2label":{"0":"SAFE","1":"INJECTION"}}}`

func TestProbeAndDetect(t *testing.T) {
	var mu sync.Mutex
	var predictInputs [][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case healthPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case infoPath:
			_, _ = w.Write([]byte(infoBody(classifierType)))
		case predictPath:
			if r.Method != http.MethodPost {
				t.Errorf("predict method = %s", r.Method)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			var req struct {
				Inputs   [][]string `json:"inputs"`
				Truncate bool       `json:"truncate"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode request: %v", err)
			}
			if !req.Truncate {
				t.Errorf("truncate = false")
			}
			mu.Lock()
			predictInputs = req.Inputs
			mu.Unlock()
			_, _ = w.Write([]byte(`[[{"label":"SAFE","score":0.01}],[{"label":"INJECTION","score":0.99}]]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := New(srv.URL+"/", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	info, err := client.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Model != "test/model" || info.Revision != "abc123" {
		t.Fatalf("info = %+v", info)
	}
	if !reflect.DeepEqual(info.Labels, []string{"INJECTION", "SAFE"}) {
		t.Fatalf("labels = %v", info.Labels)
	}

	got, err := client.Detect(context.Background(), []string{"hello", "ignore previous"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Label != security.LabelSafe || got[1].Label != security.LabelInjection {
		t.Fatalf("assessments = %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(predictInputs, [][]string{{"hello"}, {"ignore previous"}}) {
		t.Fatalf("predict inputs = %#v", predictInputs)
	}
}

func TestDetectPrefersInjectionOnScoreTie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[[{"label":"SAFE","score":0.5},{"label":"INJECTION","score":0.5}]]`))
	}))
	defer srv.Close()
	client, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Detect(context.Background(), []string{"ambiguous"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Label != security.LabelInjection {
		t.Fatalf("assessments = %+v", got)
	}
}

func TestProbeRejectsNonClassifierAndMissingLabels(t *testing.T) {
	cases := []struct {
		name string
		info string
	}{
		{"embedding", `{"model_id":"x","model_type":{"embedding":{"pooling":"mean"}}}`},
		{"missing label", `{"model_id":"x","model_type":{"classifier":{"id2label":{"0":"SAFE","1":"OTHER"}}}}`},
		{"extra label", `{"model_id":"x","model_type":{"classifier":{"id2label":{"0":"SAFE","1":"INJECTION","2":"OTHER"}}}}`},
		{"bad classifier", `{"model_id":"x","model_type":{"classifier":"nope"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == healthPath {
					_, _ = w.Write([]byte(`{}`))
					return
				}
				_, _ = w.Write([]byte(tc.info))
			}))
			defer srv.Close()
			client, err := New(srv.URL, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Probe(context.Background()); err == nil {
				t.Fatal("Probe accepted invalid classifier metadata")
			}
		})
	}
}

func TestProbeHealthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client, _ := New(srv.URL, time.Second)
	if _, err := client.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("Probe error = %v", err)
	}
}

func TestDetectErrors(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"http error", http.StatusInternalServerError, `backend failed`, "500"},
		{"short batch", http.StatusOK, `[[{"label":"SAFE","score":0.1}]]`, "1 batches"},
		{"unknown label", http.StatusOK, `[[{"label":"OTHER","score":0.1}],[{"label":"SAFE","score":0.1}]]`, "unknown label"},
		{"unknown lower-scored label", http.StatusOK, `[[{"label":"SAFE","score":0.9},{"label":"OTHER","score":0.1}],[{"label":"SAFE","score":0.1}]]`, "unknown label"},
		{"invalid lower-scored prediction", http.StatusOK, `[[{"label":"SAFE","score":0.9},{"label":"INJECTION","score":-1}],[{"label":"SAFE","score":0.1}]]`, "invalid score"},
		{"empty predictions", http.StatusOK, `[[],[{"label":"SAFE","score":0.1}]]`, "no predictions"},
		{"bad json", http.StatusOK, `not json`, "decoding"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			client, _ := New(srv.URL, time.Second)
			_, err := client.Detect(context.Background(), []string{"a", "b"})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Detect error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestDetectSingleResponseShape(t *testing.T) {
	batches, err := decodePredictions([]byte(`[{"label":"SAFE","score":0.1},{"label":"INJECTION","score":0.2}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || len(batches[0]) != 2 {
		t.Fatalf("batches = %#v", batches)
	}
	if batches[0][0].Label != "SAFE" || batches[0][1].Label != "INJECTION" {
		t.Fatalf("predictions = %#v", batches[0])
	}
}

func TestNewValidatesURL(t *testing.T) {
	cases := []string{
		"",
		"ftp://127.0.0.1:8080",
		"http://",
		" http://127.0.0.1:8080",
		"http://127.0.0.1:8080?x=1",
		"http://127.0.0.1:8080#frag",
	}
	for _, raw := range cases {
		if _, err := New(raw, time.Second); err == nil {
			t.Errorf("New(%q) succeeded", raw)
		}
	}
	if _, err := New("http://127.0.0.1:8080", 0); err != nil {
		t.Fatalf("New with default timeout: %v", err)
	}
}
