package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestF9Live040PairedSourceEffectFields(t *testing.T) {
	for _, tc := range []struct{ name, category, kind, fact string }{
		{"live040-environment", "CM-G02", "environment_sdk_payload_path", "不同的有效 Getenv 返回值"},
		{"live040-logged-sdk", "CM-G04", "logged_sdk_error_response", "Error()、Log 及响应构造均正常返回"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorded, path, source := liveF9SourceFixture(t, tc.name)
			if recorded.RulesetVersion != "0.4.0" || len(recorded.Findings) != 1 || len(recorded.Quality.Calls) != 2 {
				t.Fatal("recorded response scope changed")
			}
			baseline := recorded.Quality.Candidates[0].SourceFields242
			if baseline == nil || len(baseline.Fields) != 1 || baseline.Fields["preconditions"].Kind != tc.kind {
				t.Fatal("recorded incomplete field binding missing")
			}
			archived := recorded.Quality.Candidates[0]
			if archived.Proposal == nil || strings.Contains(recorded.Findings[0].Reason, tc.fact) {
				t.Fatal("expected unbounded main explanation in the archived report")
			}
			result, served := replayLiveF9Source(t, path, recorded)
			if len(served) != 2 || result.Quality.Execution != "COMPLETE" || len(result.Findings) != 1 || result.Findings[0].Category != tc.category {
				t.Fatalf("paired repair changed the category, call budget or gate: %s %v", result.Quality.Execution, served)
			}
			finding, candidate := result.Findings[0], result.Quality.Candidates[0]
			if candidate.SourceFields242 == nil || candidate.SourceFields242.Actor != "HOST_VERIFIED_FIELD_REPAIR" ||
				result.Quality.HostSourceRepair244 == nil || result.Quality.HostSourceRepair244.CallsAdded != 0 ||
				Hash(JSON(candidate.Proposal)) != Hash(JSON(archived.Proposal)) {
				t.Fatal("incoming model response was lost")
			}
			fields := candidate.SourceFields242.Fields
			if fields["reason"].Kind != tc.kind || fields["reason"].Text != finding.Reason ||
				fields["preconditions"].Text != finding.Preconditions || !sameEffectFieldProof(fields["reason"], fields["preconditions"]) ||
				!strings.Contains(finding.Reason, tc.fact) || finding.Suggestion != recorded.Findings[0].Suggestion {
				t.Fatalf("visible fields or independent advice drifted: %+v", finding)
			}
			unchanged := archived
			unchanged.Disposition, unchanged.Checks = "revise", nil
			var drafted ReviewDecision
			if err := json.Unmarshal(JSON(archived.Proposal), &drafted); err != nil {
				t.Fatal(err)
			}
			if drafted.Patch != nil {
				drafted.Patch.SourceFields242 = nil
			}
			drafted.SourceBasis242 = ""
			x := source
			x.hostFieldSelector244 = true
			d, selected, ok := sourceRepairDecision244(x, archived, unchanged, drafted)
			if !ok || d.Patch == nil || len(selected) != 2 || selected[0] != "preconditions" || selected[1] != "reason" {
				t.Fatal("closed scope missing when model wording has no recognized error")
			}
			unchanged.Disposition = "unresolved"
			unchanged.Checks = []string{"UNKNOWN_SDK_METHOD"}
			if _, _, ok := sourceRepairDecision244(x, archived, unchanged, drafted); ok {
				t.Fatal("paired render bypassed independent review")
			}
		})
	}
}

func TestF9Live040PairRejectsDifferentProofs(t *testing.T) {
	a := SourceFieldTemplate242{ID: "unique-reason", Kind: "environment_sdk_payload_path", Field: "reason",
		ProofSHA: "first", SourceDigest: "source", PolicyDigest: "policy"}
	b := a
	b.ID, b.Field, b.ProofSHA = "unique-precondition", "preconditions", "second"
	chosen := map[string]SourceFieldTemplate242{"preconditions": b}
	addPairedEffectFields([]SourceFieldTemplate242{a, b}, chosen)
	if len(chosen) != 1 || chosen["preconditions"].ID != b.ID {
		t.Fatal("unrelated proofs combined")
	}
	b.ProofSHA = a.ProofSHA
	chosen = map[string]SourceFieldTemplate242{"suggestion": {Kind: "read_before_guard_advice", ID: "advice"}}
	addPairedEffectFields([]SourceFieldTemplate242{a, b}, chosen)
	if len(chosen) != 1 {
		t.Fatal("paired fields displaced a separate repair")
	}
}
