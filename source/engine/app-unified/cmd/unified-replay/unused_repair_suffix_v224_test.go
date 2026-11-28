package main

import (
	"byns/audit/audit"
	"testing"
)

func unusedRepairFixture224() ([]audit.QualityCall, audit.Report) {
	calls := []audit.QualityCall{
		{Stage: "discovery", RequestSHA: "bound-discovery", RawOutput: `{"findings":[]}`},
		{Stage: "candidate_review", RequestSHA: "bound-review", RawOutput: `{"decisions":[]}`},
		{Stage: "candidate_review_repair", RequestSHA: "unused-repair", RawOutput: `{"decisions":[]}`},
	}
	r := audit.Report{Gate: "REVIEW_REQUIRED", Quality: &audit.QualityReport{
		Execution: "COMPLETE", Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED",
		Calls:      append([]audit.QualityCall(nil), calls[:2]...),
		Candidates: []audit.CandidateRecord{{Disposition: "revise"}},
	}}
	return calls, r
}

func TestV224UnusedRepairNeedsCompleteBoundPrefixAndUnchangedApproval(t *testing.T) {
	calls, report := unusedRepairFixture224()
	if !unusedRepairSuffix224(true, calls, 2, report) || unusedRepairSuffix224(false, calls, 2, report) {
		t.Fatal("opt-in complete prefix policy")
	}
	for _, variant := range []string{"partial", "executed", "semantic_approval", "fix_approval", "gate", "raw", "sha", "stage", "error", "prefix_missing", "wrong_suffix", "discovery_repair", "two_unused", "none_unused", "unresolved", "checks", "no_candidates"} {
		t.Run(variant, func(t *testing.T) {
			calls, report := unusedRepairFixture224()
			switch variant {
			case "partial":
				report.Quality.Execution = "PARTIAL"
			case "executed":
				report.Quality.SourceExecuted = true
			case "semantic_approval":
				report.Quality.Semantics = "VERIFIED"
			case "fix_approval":
				report.Quality.FixVerification = "VERIFIED"
			case "gate":
				report.Gate = "SAFE"
			case "raw":
				report.Quality.Calls[1].RawOutput = "different"
			case "sha":
				report.Quality.Calls[1].RequestSHA = "foreign"
			case "stage":
				report.Quality.Calls[1].Stage = "unbound"
			case "error":
				report.Quality.Calls[1].Error = "cancelled"
			case "prefix_missing":
				report.Quality.Calls = report.Quality.Calls[:1]
			case "wrong_suffix":
				calls[2].Stage = "business_review"
			case "discovery_repair":
				calls[1].Stage = "discovery_repair"
			case "two_unused":
				calls = append(calls, calls[2])
			case "none_unused":
				calls = calls[:2]
			case "unresolved":
				report.Quality.Candidates[0].Disposition = "unresolved"
			case "checks":
				report.Quality.Candidates[0].Checks = []string{"SOURCE_CHECK_FAILED"}
			case "no_candidates":
				report.Quality.Candidates = nil
			}
			if unusedRepairSuffix224(true, calls, 2, report) {
				t.Fatal("invalid prefix/suffix approval")
			}
		})
	}
}
