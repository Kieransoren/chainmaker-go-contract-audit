package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLedgerCategorySourceBoundary(t *testing.T) {
	const header = "package sample\nimport cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nconst table = \"settings\"\n"
	const call = "cm.Instance.PutState(table, key, value)"
	const ret = "return " + call
	for _, tc := range []struct {
		name, body, quote, category, version string
		reject                               bool
	}{
		{"exact call", ret, call, "CM-G03", "v2.3.4", true},
		{"return", ret, ret, "CM-G03", "v2.3.4", true},
		{"local error", "if err := " + call + "; err != nil {return err}; return nil", call, "CM-G03", "v2.3.4", true},
		{"local field read", "return cm.Instance.PutStateByte(table, key, item.Data)", "cm.Instance.PutStateByte(table, key, item.Data)", "CM-G03", "v2.3.4", true},
		{"distinct category", ret, call, "CM-G04", "v2.3.4", false},
		{"permission review", ret, call, "CM-G06", "v2.3.4", false},
		{"nested helper", "return cm.Instance.PutState(table, key, change())", "cm.Instance.PutState(table, key, change())", "CM-G03", "v2.3.4", false},
		{"other receiver", "return other.PutState(table, key, value)", "other.PutState(table, key, value)", "CM-G03", "v2.3.4", false},
		{"shadowed SDK identifier", "cm := other; " + ret, call, "CM-G03", "v2.3.4", false},
		{"field assignment", "item.Err = " + call + "; return nil", call, "CM-G03", "v2.3.4", false},
		{"wider effect", "record(); " + ret, "record(); " + ret, "CM-G03", "v2.3.4", false},
		{"unknown declared SDK", ret, call, "CM-G03", "v2.99.0", false},
		{"package variable", ret, call, "CM-G03", "v2.3.4", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := header
			if tc.name == "package variable" {
				src += "var retained string\n"
			}
			src += "func store(key, value string, item struct{Data []byte; Err error}) error {\n" + tc.body + "\n}\n"
			_, snapshot := testDetectionSnapshot(t, src, "", tc.version)
			discoverySourceChecks(&snapshot)
			offset := strings.Index(src, tc.quote)
			line := strings.Count(src[:offset], "\n") + 1
			ev := Evidence{"main.go", offset, offset + len(tc.quote), line, line, tc.quote}
			raw := ModelFinding{Category: tc.category, Evidence: ev, Reason: "Review the cited effect.", Preconditions: "The source path is reached.", Suggestion: "Check the source for this effect."}
			session := unifiedSession{source: snapshot, r: Report{Quality: &QualityReport{}}}
			session.consumeDiscovery(ModelOutput{Findings: []ModelFinding{raw}}, nil)
			rejected := len(session.r.Diagnostics) == 1 && session.r.Diagnostics[0].Code == ledgerCategoryCheck
			if rejected != tc.reject {
				t.Fatalf("unexpected classification: %+v", session.r.Diagnostics)
			}
			if tc.reject && (!session.partial || len(session.r.Findings) != 0 || len(session.r.Quality.RejectedModel) != 1 || session.r.Quality.RejectedModel[0] != raw) {
				t.Fatal("lost rejected draft or marked audit complete")
			}
			if !tc.reject && len(session.r.Findings) != 1 {
				t.Fatalf("independent claim suppressed: %+v", session.r.Diagnostics)
			}
		})
	}
}

func TestConciseDiscoveryPreservesCoverageAndBudget(t *testing.T) {
	p := "copy exact unique full source line"
	data := map[string]string{"source": "function body"}
	full := conciseDiscoveryEvidence("discovery", p, data, 48000)
	wire, _ := json.Marshal(data)
	if !strings.Contains(full, "every distinct supported finding") || !strings.HasPrefix(full, p) {
		t.Fatal("missing coverage or original citation protocol")
	}
	for _, tc := range []struct {
		stage, prompt string
		limit         int
	}{
		{"discovery", p, len(full) + len(wire) - 1}, {"candidate_review", p, 48000}, {"discovery", "copy exact byte offsets", 48000},
	} {
		if got := conciseDiscoveryEvidence(tc.stage, tc.prompt, data, tc.limit); got != tc.prompt {
			t.Fatal("changed another protocol or exceeded input budget")
		}
	}
}
