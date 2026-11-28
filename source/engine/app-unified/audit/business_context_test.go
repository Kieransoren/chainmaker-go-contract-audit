package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestBusinessContextReferencesRetainCompleteEvidence(t *testing.T) {
	row := capturedRows227(t)[1]
	_, source, check, first, checked, _ := fixtureFields229(t, row, false)
	plan, _, err := buildBusinessFieldPlan229(source, []BusinessCheck{check}, []BusinessDecision{first}, checked, map[string]bool{check.ID: true})
	if err != nil || len(plan.Items) != 1 || len(plan.Items[0].SuccessPaths) != 1 {
		t.Fatal("fixture", err)
	}
	path := plan.Items[0].SuccessPaths[0]
	other := path
	other.ID = "unmatched-path"
	unknown := SDKPathUnsupported194{Function: "unsupported", Reason: "unknown control flow"}
	analysis := sdkSuccessPathInput194(SDKSuccessPathAnalysis194{Version: "test", SourceDigest: source.Digest, Status: "PARTIAL", Paths: []SDKSuccessPath194{path, other}, Unsupported: []SDKPathUnsupported194{unknown}})
	data := map[string]interface{}{"files": source.Manifest.Files, "business_policy": source.Policy, "sdk_reference": sdkReference(source), "business_field_repair_plan229": plan, "sdk_success_paths": analysis}
	before := string(JSON(data))
	out := deduplicateBusinessSuccessPaths(plan, data)
	if string(JSON(data)) != before {
		t.Fatal("mutated historical input")
	}
	raw, _ := json.Marshal(out)
	original, _ := json.Marshal(data)
	if len(raw) >= len(original) {
		t.Fatal("did not reduce serialized input")
	}
	var wire map[string]interface{}
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("wire JSON")
	}
	paths := wire["sdk_success_paths"].(map[string]interface{})["paths"].([]interface{})
	ref := paths[0].(map[string]interface{})
	if ref["source_fact_json_pointer"] != "/business_field_repair_plan229/items/0/conditional_source_success_paths/0" || ref["source_fact_sha256"] != Hash(JSON(path)) {
		t.Fatal("reference must resolve to exact evidence")
	}
	resolved := wire["business_field_repair_plan229"].(map[string]interface{})["items"].([]interface{})[0].(map[string]interface{})["conditional_source_success_paths"].([]interface{})[0]
	var typed SDKSuccessPath194
	bytes, _ := json.Marshal(resolved)
	if json.Unmarshal(bytes, &typed) != nil || !reflect.DeepEqual(path, typed) {
		t.Fatal("referenced full evidence lost")
	}
	if _, exists := paths[1].(map[string]interface{})["source_fact_json_pointer"]; exists {
		t.Fatal("unmatched path replaced")
	}
	for key, value := range data {
		if key != "sdk_success_paths" && string(JSON(value)) != string(JSON(out[key])) {
			t.Fatal("nonduplicate input changed", key)
		}
	}
	for _, key := range []string{"version", "source_digest", "status", "unsupported_functions"} {
		if string(JSON(analysis[key])) != string(JSON(out["sdk_success_paths"].(map[string]interface{})[key])) {
			t.Fatal("path analysis metadata changed", key)
		}
	}
	t.Run("same-id-different-condition", func(t *testing.T) {
		altered := path
		altered.RequiredNilErrors = []string{"different-error"}
		changed := map[string]interface{}{"sdk_success_paths": sdkSuccessPathInput194(SDKSuccessPathAnalysis194{SourceDigest: source.Digest, Paths: []SDKSuccessPath194{altered}})}
		if string(JSON(deduplicateBusinessSuccessPaths(plan, changed))) != string(JSON(changed)) {
			t.Fatal("ID-only match discarded different conditions")
		}
	})
	t.Run("foreign-source", func(t *testing.T) {
		foreign := *plan
		foreign.SourceDigest = strings.Repeat("0", 64)
		if string(JSON(deduplicateBusinessSuccessPaths(&foreign, data))) != before {
			t.Fatal("foreign source reference")
		}
	})
}

func TestRepairDisplaySeparatesStageRecordsAndHTTPRequests(t *testing.T) {
	q := &QualityReport{BusinessRepair227: &BusinessRepairTrace227{Status: "REQUEST_OR_SCHEMA_FAILED_NO_RETRY", CallsAdded: 1}, Calls: []QualityCall{{Stage: "business_review_repair", Error: "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT"}}}
	r := Report{Quality: q}
	if !strings.Contains(Markdown(r), "新增阶段记录：1；HTTP 请求：0") {
		t.Fatal("pre-send refusal presented as provider request")
	}
	q.Calls[0].Usage.Requests = 1
	if !strings.Contains(Markdown(r), "新增阶段记录：1；HTTP 请求：1") {
		t.Fatal("attempted request not counted")
	}
}
