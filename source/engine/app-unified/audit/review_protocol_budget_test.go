package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestOptionalReviewProtocols(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		business, transfers, fits, impossible bool
	}{
		{name: "both-absent"}, {name: "live-business", business: true}, {name: "live-transfer", transfers: true},
		{name: "both-required", business: true, transfers: true}, {name: "already-fits", fits: true}, {name: "still-too-large", impossible: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{"files": []string{"package p // 业务证据"},
				"candidates":   []map[string]interface{}{{"required_transfer_facts": []map[string]string{}}},
				"source_facts": &SourceFacts{}, "business_policy": map[string]string{"read": "public"}}
			if tc.business {
				payload["business_checks"] = []string{"entry-check"}
			}
			if tc.transfers {
				payload["transfer_topic_checks"] = []string{"transfer"}
			}
			prompt := qualityReviewPrompt(tc.business)
			before, _ := json.Marshal(payload)
			limit := len(before) + len(prompt) - 1
			if tc.fits {
				limit++
			}
			if tc.impossible {
				limit = len(before)
			}
			got, ok := fitOptionalReviewProtocols(prompt, payload, limit)
			after, _ := json.Marshal(payload)
			if !bytes.Equal(before, after) {
				t.Fatal("changed the review evidence")
			}
			if tc.fits || tc.impossible || (tc.business && tc.transfers) {
				if ok || got != prompt {
					t.Fatal("modified an ineligible review")
				}
				return
			}
			if !ok || len(got)+len(after) > limit || !strings.Contains(got, structuredSourceClaimContract) ||
				strings.Contains(got, businessCauseContract) != tc.business || strings.Contains(got, transferReviewContract) != tc.transfers ||
				strings.Contains(got, transferFactsContract) != tc.transfers || strings.Contains(got, noBusinessReviewContract) == tc.business {
				t.Fatal("wrong review obligations")
			}
		})
	}
}

func TestOptionalReviewProtocolsPreserveUnrecognizedInputs(t *testing.T) {
	for _, edit := range []func(map[string]interface{}, map[string]interface{}){
		func(p, c map[string]interface{}) { delete(p, "source_facts") },
		func(p, c map[string]interface{}) { p["source_facts"] = &SourceFacts{Transfers: []TransferTrace{{}}} },
		func(p, c map[string]interface{}) { p["candidates"] = nil },
		func(p, c map[string]interface{}) { delete(c, "required_transfer_facts") },
		func(p, c map[string]interface{}) {
			c["required_transfer_facts"] = []map[string]string{{"fact_id": "present"}}
		},
		func(p, c map[string]interface{}) { c["new_transfer_proof"] = true },
		func(p, c map[string]interface{}) { p["native_transfer_stages"] = true },
	} {
		c := map[string]interface{}{"required_transfer_facts": []map[string]string{}}
		p := map[string]interface{}{"source_facts": &SourceFacts{}, "candidates": []map[string]interface{}{c}}
		edit(p, c)
		if reviewHasNoTransferInputs(p) {
			t.Fatal("missing or required input treated as empty")
		}
	}
}

func TestExactBaseRuleRestatement(t *testing.T) {
	const quote = "count := 2"
	const code = "package p\nfunc f() {\n\t" + quote + "\n}\n"
	_, source := qualityFixture(t, code)
	start := strings.Index(code, quote)
	e := Evidence{File: "main.go", Start: start, End: start + len(quote), StartLine: 3, EndLine: 3, Quote: quote}
	f := Finding{ID: "rule-1", Category: "CM-G05", Origin: "RULE", Kind: "EXACT", Title: "title", Reason: "reason", Preconditions: "premise", Suggestion: "fix", Evidence: e}
	raw := ModelFinding{Category: f.Category, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion, Evidence: Evidence{File: e.File, Quote: e.Quote}}
	for _, tc := range []struct {
		name   string
		change func(*Finding, *ModelFinding)
		want   bool
	}{
		{"exact-copy", func(*Finding, *ModelFinding) {}, true},
		{"new-reason", func(f *Finding, m *ModelFinding) { m.Reason = f.Title }, false},
		{"new-condition", func(f *Finding, m *ModelFinding) { m.Preconditions += "x" }, false},
		{"new-advice", func(f *Finding, m *ModelFinding) { m.Suggestion += "x" }, false},
		{"wrong-location", func(f *Finding, m *ModelFinding) { m.Evidence.Start = 1 }, false},
		{"heuristic", func(f *Finding, m *ModelFinding) { f.Kind = "HEURISTIC" }, false},
		{"different-category", func(f *Finding, m *ModelFinding) { m.Category = "CM-G03" }, false},
		{"unknown-category", func(f *Finding, m *ModelFinding) { m.Category = "CM-X"; f.Category = m.Category }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, draft := f, raw
			tc.change(&rule, &draft)
			s := unifiedSession{source: source}
			s.r.Findings = []Finding{rule}
			if (s.discoveryRuleRestatement(draft, nil) == f.ID) != tc.want {
				t.Fatal("unexpected duplicate decision")
			}
		})
	}
}
