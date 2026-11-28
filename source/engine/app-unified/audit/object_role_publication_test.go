package audit

import (
	"context"
	"strings"
	"testing"
)

func TestObjectRoleReasonPublishedFromSource(t *testing.T) {
	const policy = `{"protected_methods":{"publish":"@storemap-role/v2 Origin catalog/publisher catalog/$note"}}`
	source := strings.Replace(strings.Replace(storeRoleFixture, "ROLE_CHECK", "", 1),
		`[]string{"current"}`, `[]string{note}`, 1)
	dir, snapshot := storeRoleFixtureSource(t, source, policy, true)
	expected := Scan(snapshot).Findings
	if len(expected) != 1 {
		t.Fatalf("expected one rule finding, got %v", expected)
	}
	badReason := expected[0].Suggestion
	caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
		switch v := output.(type) {
		case *ModelOutput:
			v.Findings = []ModelFinding{}
		case *ReviewOutput:
			rows := input.(map[string]interface{})["candidates"].([]map[string]interface{})
			if len(rows) != 1 {
				t.Fatalf("expected one candidate, got %v", rows)
			}
			v.Decisions = []ReviewDecision{{
				ID: rows[0]["candidate_id"].(string), Disposition: "revise", Basis: "核对发布入口的账户写入",
				Patch: &ReviewPatch{Reason: &badReason},
			}}
		}
		return Usage{Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: true}, nil
	}
	store := Store{Root: t.TempDir()}
	report, err := runUnified(context.Background(), store,
		Request{Path: dir, Project: "source-reason", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || len(report.Findings) != 1 || report.Findings[0].Reason != expected[0].Reason {
		t.Fatalf("source reason did not survive review: %v %+v", err, report.Findings)
	}
	review := report.Quality.Candidates[0].Proposal
	if review == nil || review.Patch == nil || review.Patch.Reason == nil || *review.Patch.Reason != badReason {
		t.Fatal("proposal was not retained")
	}
	if _, _, err := store.Load(report.ID); err != nil {
		t.Fatal(err)
	}
	report.Findings[0].Reason = badReason
	if validateReportEffectScopes(snapshot, report) == nil {
		t.Fatal("accepted replaced reason")
	}
	report.Findings = nil
	if validateReportEffectScopes(snapshot, report) == nil {
		t.Fatal("accepted missing source-backed finding")
	}
}
