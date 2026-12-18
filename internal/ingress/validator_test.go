package ingress

import (
	"testing"

	"github.com/ADPer0705/outpost/internal/core"
)

func TestParseStrictJSONRPC(t *testing.T) {
	validCases := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"req-1","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}
	for _, raw := range validCases {
		if _, errResp := ParseStrictJSONRPC([]byte(raw)); errResp != nil {
			t.Fatalf("expected valid frame %s, got err=%+v", raw, errResp)
		}
	}

	invalidCases := []struct {
		name     string
		raw      string
		wantCode int
		wantID   string
	}{
		{
			name:     "empty",
			raw:      "   ",
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "scalar string body",
			raw:      `"hello"`,
			wantCode: core.ErrCodeParse,
			wantID:   "null",
		},
		{
			name:     "bad json",
			raw:      `{"jsonrpc":`,
			wantCode: core.ErrCodeParse,
			wantID:   "null",
		},
		{
			name:     "batch",
			raw:      `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "wrong version preserves scalar id",
			raw:      `{"jsonrpc":"1.0","id":42,"method":"ping"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "42",
		},
		{
			name:     "float id",
			raw:      `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "exponent id",
			raw:      `{"jsonrpc":"2.0","id":1e2,"method":"ping"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "bool id",
			raw:      `{"jsonrpc":"2.0","id":true,"method":"ping"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "object id",
			raw:      `{"jsonrpc":"2.0","id":{},"method":"ping"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   "null",
		},
		{
			name:     "missing method",
			raw:      `{"jsonrpc":"2.0","id":"abc"}`,
			wantCode: core.ErrCodeInvalidRequest,
			wantID:   `"abc"`,
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, errResp := ParseStrictJSONRPC([]byte(tc.raw))
			if errResp == nil || errResp.Error == nil {
				t.Fatalf("expected JSON-RPC error for %s", tc.raw)
			}
			if errResp.Error.Code != tc.wantCode || string(errResp.ID) != tc.wantID {
				t.Fatalf("got code=%d id=%s, want code=%d id=%s",
					errResp.Error.Code, errResp.ID, tc.wantCode, tc.wantID)
			}
		})
	}
}
