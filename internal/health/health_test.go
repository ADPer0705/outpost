package health

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	if Path != "/health" {
		t.Fatalf("Path = %q, want /health", Path)
	}
}

func TestResponseJSONContract(t *testing.T) {
	data, err := json.Marshal(Response{
		Service:  "outpost",
		Version:  "test",
		Status:   StatusOK,
		Total:    2,
		Enabled:  1,
		Disabled: 1,
		Ready:    1,
		Upstreams: []Upstream{{
			Name:              "echo",
			Enabled:           true,
			Transport:         "stdio",
			Status:            "ready",
			Tools:             1,
			Prompts:           1,
			Resources:         2,
			ResourceTemplates: 1,
			Restarts:          1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"status":"ok"`,
		`"enabled":1`,
		`"disabled":1`,
		`"ready":1`,
		`"transport":"stdio"`,
		`"resources":2`,
		`"resourceTemplates":1`,
		`"restarts":1`,
	} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("response JSON missing %s:\n%s", want, data)
		}
	}
}
