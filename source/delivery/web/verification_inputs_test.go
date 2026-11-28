package web

import (
	"byns/audit/audit"
	"byns/delivery/verification"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestVerificationUploadChecksIndependentEvidence(t *testing.T) {
	s, fixture, r, raw := configuredChainFixture(t)
	const source = "package fixture\nfunc Read() string { return \"ok\" }\n"
	for _, tc := range []struct {
		name                                   string
		source                                 interface{}
		report                                 string
		domain                                 string
		wantHTTP                               int
		status, integrity, sourceStatus, rules string
	}{
		{"match", []verification.File{{Path: "main.go", Data: []byte(source)}}, string(raw), "chain1", 200, "MATCH", "MATCH", "MATCH", "MATCH"},
		{"source differs", []verification.File{{Path: "main.go", Data: []byte(source + " ")}}, string(raw), "chain1", 200, "MISMATCH", "MATCH", "MISMATCH", "MATCH"},
		{"byte mismatch", []verification.File{{Path: "main.go", Data: []byte(source)}}, string(raw) + " ", "chain1", 200, "MISMATCH", "MISMATCH", "NOT_CHECKED", "NOT_CHECKED"},
		{"wrong domain", []verification.File{{Path: "main.go", Data: []byte(source)}}, string(raw), "other", 200, "DOMAIN_MISMATCH", "DOMAIN_MISMATCH", "NOT_CHECKED", "NOT_CHECKED"},
		{"invalid report", []verification.File{{Path: "main.go", Data: []byte(source)}}, "{}", "chain1", 200, "INVALID", "INVALID", "NOT_CHECKED", "NOT_CHECKED"},
		{"omitted", nil, string(raw), "chain1", 200, "MATCH", "MATCH", "NOT_PROVIDED", "MATCH"},
		{"null", json.RawMessage("null"), string(raw), "chain1", 400, "", "", "", ""},
		{"missing bytes", json.RawMessage(`[{"path":"main.go"}]`), string(raw), "chain1", 400, "", "", "", ""},
		{"invalid UTF-8", []verification.File{{Path: "main.go", Data: []byte{255}}}, string(raw), "chain1", 400, "", "", "", ""},
		{"oversize", []verification.File{{Path: "main.go", Data: []byte(strings.Repeat("a", audit.MaxBytes+1))}}, string(raw), "chain1", 413, "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.proof.ChainID = tc.domain
			before := fixture.queries
			q := map[string]interface{}{"report_id": r.ID, "raw": tc.report, "backend": "chainmaker-sdk", "verify_current_rules": true}
			if tc.source != nil {
				q["source_files"] = tc.source
			}
			w := postChainFixture(s, context.Background(), "/api/verifications", audit.JSON(q))
			if w.Code != tc.wantHTTP || fixture.writes != 0 {
				t.Fatal(w.Code, w.Body.String(), fixture.writes)
			}
			if w.Code != 200 {
				if fixture.queries != before {
					t.Fatal("malformed source triggered SDK lookup")
				}
				return
			}
			var v chainVerification
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Status != tc.status || v.ReportIntegrity != tc.integrity || v.Source != tc.sourceStatus || v.Rules != tc.rules {
				t.Fatal(err, w.Body.String())
			}
		})
	}
}
