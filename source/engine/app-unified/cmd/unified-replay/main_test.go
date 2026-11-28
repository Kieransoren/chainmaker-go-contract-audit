package main

import (
	"byns/audit/audit"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestV206ReplayPreservesOnlyBoundRecordedJSONFailures(t *testing.T) {
	body := `{"test":1}`
	bad := `{"decisions":[}`
	for _, tt := range []struct {
		name, code, raw string
		allow, pass     bool
	}{
		{"disabled", "MODEL_JSON_INVALID: invalid character", bad, false, false},
		{"recorded", "MODEL_JSON_INVALID: invalid character", bad, true, true},
		{"network", "MODEL_HTTP_500", bad, true, false},
		{"validJSON", "MODEL_JSON_INVALID: invalid character", `{"decisions":[]}`, true, false},
		{"empty", "MODEL_JSON_INVALID: unexpected EOF", "", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			call := audit.QualityCall{RequestSHA: audit.Hash([]byte(body)), Error: tt.code, RawOutput: tt.raw}
			tr := &replayTransport{tapes: map[string]*tape{"one": {calls: []audit.QualityCall{call}}}, allowJSONFailure: tt.allow}
			req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), tapeID{}, "one"), "POST", "https://api.deepseek.com/chat/completions", strings.NewReader(body))
			resp, err := tr.RoundTrip(req)
			if (err == nil) != tt.pass {
				t.Fatal(err)
			}
			if tt.pass {
				if tr.tapes["one"].next != 1 || tr.bodies != 1 {
					t.Fatal("answer not consumed")
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if !strings.Contains(string(raw), "choices") {
					t.Fatal("invalid provider envelope")
				}
			} else if tr.tapes["one"].next != 0 {
				t.Fatal("failure consumed")
			}
		})
	}
}
func TestV206ReplayJSONAdapterNeverRelaxesRequestBinding(t *testing.T) {
	tr := &replayTransport{tapes: map[string]*tape{"one": {calls: []audit.QualityCall{{RequestSHA: audit.Hash([]byte("old")), Error: "MODEL_JSON_INVALID: bad", RawOutput: "{"}}}}, allowJSONFailure: true}
	req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), tapeID{}, "one"), "POST", "https://api.deepseek.com/chat/completions", strings.NewReader("changed"))
	if _, err := tr.RoundTrip(req); err == nil || tr.tapes["one"].next != 0 || tr.mismatches != 1 {
		t.Fatal("request mismatch accepted", err)
	}
}
