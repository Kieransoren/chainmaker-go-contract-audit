package audit

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestBoundPathResponseFormat(t *testing.T) {
	makeInput := func() map[string]interface{} {
		rows := []map[string]interface{}{}
		for i, cat := range []string{"CM-G06", "CM-G07"} {
			id := []string{"candidate-0001", "candidate-0002"}[i]
			f := Finding{ID: id + "-source", Origin: "RULE", Category: cat}
			rows = append(rows, map[string]interface{}{"candidate_id": id, "finding": f,
				"host_security_paths":  []SecurityPath{{Entry: "caption", Category: cat, FindingID: f.ID, Route: []Evidence{{}}, Effects: []Evidence{{}}}},
				"required_claim_facts": []map[string]string{}, "required_transfer_facts": []map[string]string{}})
		}
		return map[string]interface{}{"candidates": rows, "source_facts": &SourceFacts{}}
	}
	ids, order := plainPathReviewIDs(makeInput())
	if !reflect.DeepEqual(ids, []string{"candidate-0001", "candidate-0002"}) || !order {
		t.Fatal(ids, order)
	}
	raw, err := json.Marshal(pathResponseFormat(context.WithValue(context.Background(), pathResponseFormatKey{}, ids)))
	if err != nil || !json.Valid(raw) || !strings.Contains(string(raw), `"maxItems":2`) ||
		!strings.Contains(string(raw), `"unresolved"`) || strings.Contains(string(raw), `"claims"`) {
		t.Fatal(string(raw), err)
	}
	if !reflect.DeepEqual(pathResponseFormat(context.Background()), map[string]string{"type": "json_object"}) {
		t.Fatal("changed default transport")
	}
	for name, change := range map[string]func(map[string]interface{}, []map[string]interface{}){
		"duplicate-id": func(_ map[string]interface{}, r []map[string]interface{}) {
			r[1]["candidate_id"] = r[0]["candidate_id"]
		},
		"other-category": func(_ map[string]interface{}, r []map[string]interface{}) {
			f := r[0]["finding"].(Finding)
			f.Category = "CM-G05"
			r[0]["finding"] = f
		},
		"detached-path": func(_ map[string]interface{}, r []map[string]interface{}) {
			r[0]["host_security_paths"].([]SecurityPath)[0].FindingID = "elsewhere"
		},
		"no-route": func(_ map[string]interface{}, r []map[string]interface{}) {
			r[0]["host_security_paths"].([]SecurityPath)[0].Route = nil
		},
		"claim": func(_ map[string]interface{}, r []map[string]interface{}) {
			r[0]["required_claim_facts"] = []map[string]string{{"id": "fact"}}
		},
		"transfer": func(_ map[string]interface{}, r []map[string]interface{}) {
			r[0]["required_transfer_facts"] = []map[string]string{{"id": "fact"}}
		},
		"source-ref":        func(_ map[string]interface{}, r []map[string]interface{}) { r[0]["source_field_catalog242"] = true },
		"business":          func(m map[string]interface{}, _ []map[string]interface{}) { m["business_checks"] = true },
		"return-obligation": func(m map[string]interface{}, _ []map[string]interface{}) { m["source_return_checks"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			m := makeInput()
			change(m, m["candidates"].([]map[string]interface{}))
			if got, _ := plainPathReviewIDs(m); len(got) != 0 {
				t.Fatal(got)
			}
		})
	}
}

func TestPolicyBoundWritebackAdvice(t *testing.T) {
	for _, tc := range []struct{ name, policy, guard string }{
		{"declared", `{"protected_methods":{"refresh":"requireWriter"}}`, "requireWriter"},
		{"unspecified", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, s := testDetectionSnapshot(t, strings.Replace(detectionFixture, "PLACE_GUARD", "", 1), tc.policy, "v2.3.4")
			r := repairReportFor(t, s, "CM-G07")
			attachSourceRepairs(s, &r)
			f := r.Findings[0]
			if f.SourceRepair == nil || f.SourceRepair.Kind != responseAwareConditionalRepair || f.SourceRepair.PolicyGuard != tc.guard ||
				strings.Contains(f.Suggestion, "保留原有鉴权") || !strings.Contains(f.Suggestion, "鉴权") || !strings.Contains(f.Suggestion, "读写错误处理") ||
				(tc.guard != "" && !strings.Contains(f.Suggestion, tc.guard)) || validateSourceRepairs(s, r) != nil {
				t.Fatal(f)
			}
			r.Findings[0].SourceRepair.PolicyGuard = "wrong"
			if validateSourceRepairs(s, r) == nil {
				t.Fatal("accepted a detached policy name")
			}
			r = repairReportFor(t, s, "CM-G07")
			r.RulesetVersion = legacyDetectionRulesR62
			attachSourceRepairs(s, &r)
			f = r.Findings[0]
			if f.SourceRepair.Kind != conditionalCallRepair || !strings.Contains(f.Suggestion, "保留原有鉴权") ||
				validateSourceRepairs(s, r) != nil {
				t.Fatal("archived wording changed")
			}
		})
	}
}
