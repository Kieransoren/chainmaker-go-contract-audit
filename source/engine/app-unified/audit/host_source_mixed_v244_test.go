package audit

import (
	"context"
	"encoding/json"
	"testing"
)

// Synthetic batch-composition control on one pinned source, not two independent
// accuracy samples: one locally repaired candidate and one remote repair.
func TestV244MixedHostAndModelRepairRetainsBothDecisions(t *testing.T) {
	row := capturedLoop244(t)
	dir, source := materializeRejectedSource223(t, row.capturedRejectedList223)
	var one, two CandidateRecord
	json.Unmarshal(JSON(row.Report.Quality.Candidates[0]), &one)
	json.Unmarshal(JSON(one), &two)
	two.ID = "candidate-0002"
	var first ReviewOutput
	json.Unmarshal(JSON(row.Review), &first)
	second := first.Decisions[0]
	second.ID = two.ID
	second.SourceBasis242 = "sf_forged"
	first.Decisions = append(first.Decisions, second)
	original := []CandidateRecord{one, two}
	checked, err := applyReview(source, original, first, sdkReference(source))
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the old whole-batch merge: the second correction is valid,
	// while replaying the original first decision revives its rejected text.
	secondCorrection := sourceDecision242(sourceFixture242{Decision: row.Review.Decisions[0]}, two.ID, sourceFieldRegistry242(source, two.Draft))
	oldMerge := first
	oldMerge.Decisions = []ReviewDecision{first.Decisions[0], secondCorrection}
	old, err := applyReview(source, original, oldMerge, sdkReference(source))
	if err != nil || old[0].Disposition != "unresolved" || old[1].Disposition == "unresolved" {
		t.Fatal("old merge counterexample not reproduced", err)
	}
	calls := 0
	model := qualityTestConfig()
	model.Kind = "recorded-callback" // No live budget, HTTP or persistence in this composition test.
	session := &unifiedSession{q: Request{Path: dir, Model: model}, source: source, r: Report{Quality: &QualityReport{SDK: sdkReference(source), Calls: []QualityCall{{Stage: "candidate_review", Usage: Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}}}}}, caller: func(_ context.Context, _ ModelConfig, _ string, input interface{}, output interface{}) (Usage, error) {
		calls++
		data := input.(map[string]interface{})
		items := data["candidates"].([]map[string]interface{})
		if len(items) != 1 || items[0]["candidate_id"] != two.ID {
			t.Fatal("HOST-completed candidate sent back to model")
		}
		decision := sourceDecision242(sourceFixture242{Decision: row.Review.Decisions[0]}, two.ID, sourceFieldRegistry242(source, two.Draft))
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal(JSON(ReviewOutput{Decisions: []ReviewDecision{decision}}), output)
	}}
	updated, err := session.repairReview(context.Background(), original, first, checked, nil)
	if err != nil || len(updated) != 2 || calls != 1 {
		t.Fatal("mixed repair", err, calls, "initial checks", checked[0].Checks, checked[1].Checks, "trace", string(JSON(session.r.Quality.ReviewRepair)))
	}
	for _, c := range updated {
		if c.Disposition == "unresolved" || len(c.Checks) > 0 {
			t.Fatal("a resolved candidate was lost", JSON(updated))
		}
	}
	if updated[0].SourceFields242.Actor != "HOST_VERIFIED_FIELD_REPAIR" || updated[1].SourceFields242.Actor != "MODEL_SELECTION_WITH_HOST_SOURCE_RENDERING" {
		t.Fatal("selectors or provenance mixed")
	}
	if string(JSON(updated[0].Proposal)) != string(JSON(first.Decisions[0])) {
		t.Fatal("original MODEL proposal rewritten")
	}
}
