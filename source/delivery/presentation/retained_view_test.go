package presentation

import (
	"byns/audit/audit"
	"encoding/json"
	"testing"
)

func TestRetainedSDKRuleView(t *testing.T) {
	original := map[string]interface{}{"finding_id": "source1", "origin": "RULE", "category": "CM-G04", "evidence_kind": "EXACT",
		"evidence": map[string]interface{}{"file": "store.go", "quote": "cm.Instance.PutState(k,f,v)"},
		"reason":   audit.UncheckedSDKReason, "preconditions": audit.UncheckedSDKScope, "suggestion": audit.UncheckedSDKAdvice}
	model := map[string]interface{}{"candidate_id": "c1", "disposition": "revise", "patch": map[string]interface{}{"suggestion": "bad SDK call"}}
	base := map[string]interface{}{"candidate_id": "c1", "disposition": "unresolved", "checks": []interface{}{audit.SDKAdviceArgumentCheck},
		"original": original, "draft": original, "model_proposal": model}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]interface{})
		ok   bool
	}{
		{"retained", func(c map[string]interface{}) {}, true},
		{"different_review", func(c map[string]interface{}) { object(c["model_proposal"])["candidate_id"] = "foreign" }, false},
		{"foreign_text", func(c map[string]interface{}) { object(c["original"])["reason"] = "model text" }, false},
		{"foreign_check", func(c map[string]interface{}) { c["checks"] = []interface{}{audit.SDKAdviceReasonCheck, "foreign"} }, false},
		{"different_evidence", func(c map[string]interface{}) { object(object(c["draft"])["evidence"])["file"] = "elsewhere.go" }, false},
		{"nonstatic", func(c map[string]interface{}) { object(c["original"])["origin"] = "LLM" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c map[string]interface{}
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			tc.edit(c)
			if got := retainedSDKRule(c); got != tc.ok {
				t.Fatalf("render fixed text = %v, want %v", got, tc.ok)
			}
		})
	}
	var f map[string]interface{}
	doc, _ := json.Marshal(original)
	if err := json.Unmarshal(doc, &f); err != nil {
		t.Fatal(err)
	}
	if !showRetainedSDKRule(f, original) {
		t.Fatal("unchanged rule should be visible")
	}
	f["suggestion"] = "model edit"
	if showRetainedSDKRule(f, original) {
		t.Fatal("changed rule cannot use fixed-text rendering")
	}
}
