package audit

import (
	"context"
	"strings"
	"testing"
)

func TestRepairFieldPlanBindsFailureToOriginalAndProposedFields(t *testing.T) {
	s, _, _, checked, good := repairFixture(t)
	c := checked[0]
	p := buildRepairFieldPlan(s.source, c)
	if len(p.RequiredPatchFields) != 1 || p.RequiredPatchFields[0] != "preconditions" || len(p.Failures) == 0 || p.Failures[0].Field != "preconditions" {
		t.Fatal(p)
	}
	if repairPatchHasRequiredFields(c.ProposalOrZeroForTest(), p) {
		t.Fatal("bad original accepted without patch")
	}
	if !repairPatchHasRequiredFields(good, p) {
		t.Fatal("corrected field rejected")
	}
	// A prior proposal can introduce a problem while the original is valid.
	bad := c.Draft.Preconditions
	c.Draft.Preconditions = *good.Patch.Preconditions
	d := *c.Proposal
	d.Disposition = "revise"
	d.Patch = &ReviewPatch{Preconditions: &bad}
	c.Proposal = &d
	p = buildRepairFieldPlan(s.source, c)
	if len(p.Failures) == 0 || len(p.RequiredPatchFields) != 0 {
		t.Fatal("valid original was forced to change", p)
	}
	d.Disposition = "accept"
	d.Patch = nil
	if !repairPatchHasRequiredFields(d, p) {
		t.Fatal("revert to valid original rejected")
	}
}

func (c CandidateRecord) ProposalOrZeroForTest() ReviewDecision {
	if c.Proposal != nil {
		return *c.Proposal
	}
	return ReviewDecision{}
}

func TestRepairFieldPlanSeparatesBasisFromPatch(t *testing.T) {
	s, _, _, checked, good := repairFixture(t)
	c := checked[0]
	c.Draft.Preconditions = *good.Patch.Preconditions
	c.Proposal = &ReviewDecision{Disposition: "accept"}
	c.Basis = "负金额使 senderBalance>=amount 对负数恒成立。"
	p := buildRepairFieldPlan(s.source, c)
	if len(p.RequiredPatchFields) != 0 || len(p.Failures) != 1 || p.Failures[0].Field != "basis" {
		t.Fatal(p)
	}
}

func TestCompactRepairRequiresFailedFieldRatherThanNeighbor(t *testing.T) {
	s, original, first, checked, _ := repairFixture(t)
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		calls++
		plan := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]["repair_field_plan"].(RepairFieldPlan)
		if !strings.Contains(prompt, nativeRepairProtocol) || !strings.HasSuffix(prompt, repairFieldContract) || len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
			t.Fatal("field protocol not supplied")
		}
		d := first.Decisions[0]
		d.Disposition = "revise"
		advice := "保留读写错误传播。"
		d.Patch = &ReviewPatch{Suggestion: &advice}
		out.(*ReviewOutput).Decisions = []ReviewDecision{d}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	updated, e := s.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || string(JSON(updated)) != string(JSON(checked)) || !strings.HasPrefix(s.r.Quality.ReviewRepair.Error, "REPAIR_REQUIRED_PATCH_FIELD_MISSING:") {
		t.Fatal(e, updated, s.r.Quality.ReviewRepair)
	}
}

func TestCompactRepairReducesPromptWithoutRemovingSource(t *testing.T) {
	s, original, first, checked, good := repairFixture(t)
	s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		legacy := qualityReviewPrompt(false) + reviewRepairContract + transferBranchReviewContract + transferCompactReviewContract
		if len(prompt) >= len(legacy) {
			t.Fatal("prompt did not shrink", len(prompt), len(legacy))
		}
		data := in.(map[string]interface{})
		files := data["files"].([]map[string]string)
		for _, f := range s.source.Manifest.Files {
			if strings.HasSuffix(f.Path, ".go") {
				found := false
				for _, v := range files {
					found = found || v["path"] == f.Path && v["source"] == string(f.Data)
				}
				if !found {
					t.Fatal("source omitted", f.Path)
				}
			}
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{good}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	u, e := s.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || u[0].Disposition != "revise" {
		t.Fatal(e, u)
	}
}
