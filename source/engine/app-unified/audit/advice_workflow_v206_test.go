package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV206UnifiedWorkflowUsesToolCounterexamplesInOneBoundedRepair(t *testing.T) {
	s, f := adviceFixture206(t)
	f.Reason += "这些输入被写入并返回。"
	f.Preconditions = "不涉及SDK读写成功与否的假设。"
	f.Suggestion = `先判断 parsed<1||parsed>90，不满足则返回 sdk.Error("range")。`
	dir := t.TempDir()
	for _, file := range s.Manifest.Files {
		if err := os.WriteFile(filepath.Join(dir, file.Path), file.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fact := factsFor(s).Numeric[0]
	calls := 0
	initialHadProof := false
	repairHadProof := false
	caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		calls++
		if prompt == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
		} else {
			encoded := string(JSON(in))
			initialHadProof = initialHadProof || strings.Contains(encoded, "NUMERIC_ADVICE_REJECT_PREDICATE_COUNTEREXAMPLE") && strings.Contains(encoded, "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_DENIED")
			for _, c := range in.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := ReviewDecision{ID: c["candidate_id"].(string), Disposition: "accept", Basis: "257转换为1，通过窄化后的检查，原始输入超出声明范围。", Claims: []EvidenceClaim{{FactID: fact.ID, Kind: "numeric_bypass", Input: "257", Parsed: boolRef(true), Converted: "1", Passes: boolRef(true)}}}
				if strings.Contains(prompt, reviewRepairContract) {
					repairHadProof = strings.Contains(encoded, "required_patch_fields") && strings.Contains(encoded, "suggestion") && strings.Contains(encoded, "preconditions") && strings.Contains(encoded, "proposed_reject")
					advice := `先判断 parsed<1||parsed>90，越界即返回 sdk.Error("range")，再转换；保留解析和SDK写入错误传播。`
					pre := "解析成功且SDK写入成功。"
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Suggestion: &advice, Preconditions: &pre}
				}
				out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "range-tool-workflow", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || calls != 3 || !initialHadProof || !repairHadProof || report.Quality.ReviewRepair == nil || report.Quality.ReviewRepair.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || report.Quality.Execution != "COMPLETE" {
		t.Fatalf("calls=%d initial=%v repair=%v err=%v quality=%s", calls, initialHadProof, repairHadProof, err, JSON(report.Quality))
	}
	if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Quality.SourceExecuted {
		t.Fatal("tool result overapproved report")
	}
	if len(report.Quality.Candidates) != 1 || len(report.Quality.Candidates[0].RangeAdviceProofs206) != 1 || report.Quality.Candidates[0].RangeAdviceProofs206[0].Proof.Status != "EQUIVALENT_IN_BOUND_DOMAIN" {
		t.Fatal("final tool provenance missing")
	}
	if len(report.Quality.ReviewRepair.InitialCandidates[0].RangeAdviceProofs206) == 0 {
		t.Fatal("initial failed tool proof discarded")
	}
}
