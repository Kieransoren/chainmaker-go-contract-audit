package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repairFixture(t *testing.T) (*unifiedSession, []CandidateRecord, ReviewOutput, []CandidateRecord, ReviewDecision) {
	t.Helper()
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: "负金额可导致反向余额移动。", Preconditions: "amount<0；senderBalance>=amount；senderKey!=receiverKey；解析与两次读取和两次写入成功；receiverBalance+amount 不发生回绕。", Suggestion: "先拒绝 amount<0，再检查 receiverBalance>math.MaxInt-amount，保留零值语义及读写错误传播。"}
	original := []CandidateRecord{{ID: "one", Original: f, Draft: f}}
	claim := TransferClaim{FactID: tr.ID, Kind: "negative_amount_path", Bits: 64, From: "20", To: "40", Amount: "-10", Allows: boolRef(true), FromAfter: "30", ToAfter: "30", Wrap: boolRef(false), TotalBefore: "60", TotalAfter: "60"}
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "条件见证与源码计算一致，仍需业务复核。", TransferClaims: []TransferClaim{claim}}
	first := ReviewOutput{Decisions: []ReviewDecision{d}}
	checked, e := applyReview(s, original, first, sdkReference(s))
	if e != nil || checked[0].Disposition != "unresolved" {
		t.Fatal(e, checked)
	}
	pre := "amount<0；senderBalance>=amount；senderKey!=receiverKey；金额和余额成功解析；两次GetStateFromKey和两次PutStateFromKey均成功；本次有符号整数运算不发生回绕。"
	good := d
	good.Disposition = "revise"
	good.Patch = &ReviewPatch{Preconditions: &pre}
	u := Usage{Requests: 1, InputTokens: 100, OutputTokens: 20, CostKnownUSD: true, CostEstimateUSD: .001}
	session := &unifiedSession{source: s, q: Request{Model: qualityTestConfig()}, store: Store{Root: t.TempDir()}, r: Report{AIStatus: "OK", Usage: u, Quality: &QualityReport{SDK: sdkReference(s), Calls: []QualityCall{{Stage: "candidate_review", Usage: u, RawOutput: string(JSON(first))}}}}}
	return session, original, first, checked, good
}

func TestBoundedReviewCorrectionPreservesInitialFailureAndCountsCost(t *testing.T) {
	s, original, first, checked, good := repairFixture(t)
	before := string(JSON(checked))
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if !strings.Contains(p, reviewRepairContract) || !strings.Contains(string(JSON(in)), "TRANSFER_BOTH_OPERATIONS_NOWRAP_UNSPECIFIED") || !strings.Contains(string(JSON(in)), "-200") {
			t.Fatal("source feedback not sent")
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{good}
		return Usage{Requests: 1, InputTokens: 80, OutputTokens: 30, CostKnownUSD: true, CostEstimateUSD: .002}, nil
	}
	updated, e := s.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || updated[0].Disposition != "revise" || len(updated[0].Checks) > 0 || string(JSON(checked)) != before {
		t.Fatal(e, calls, updated)
	}
	trace := s.r.Quality.ReviewRepair
	if trace.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || trace.CallsAdded != 1 || string(JSON(trace.InitialCandidates)) != before || trace.InitialOutput.Decisions[0].Disposition != "accept" || trace.Output == nil {
		t.Fatal(trace)
	}
	if s.r.Usage.Requests != 2 || s.r.Usage.InputTokens != 180 || s.r.Usage.OutputTokens != 50 || s.r.Usage.CostEstimateUSD != .003 || s.r.Quality.Calls[1].Stage != "candidate_review_repair" {
		t.Fatal(s.r.Usage)
	}
	if md := Markdown(s.r); !strings.Contains(md, "追加 AI 修订") || !strings.Contains(md, "首次输出与检查保留") {
		t.Fatal("repair history absent from Markdown")
	}
	s.repairReview(context.Background(), original, first, checked, nil)
	if calls != 1 {
		t.Fatal("second correction sent")
	}
}

func TestReviewCorrectionRunsThroughUnifiedWorkflow(t *testing.T) {
	s, original, first, _, good := repairFixture(t)
	dir := t.TempDir()
	for _, f := range s.source.Manifest.Files {
		if e := AtomicWrite(filepath.Join(dir, f.Path), f.Data); e != nil {
			t.Fatal(e)
		}
	}
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			f := original[0].Draft
			out.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
		} else {
			for _, c := range in.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := first.Decisions[0]
				if strings.Contains(p, reviewRepairContract) {
					d = good
				}
				d.ID = c["candidate_id"].(string)
				out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "repair-integration", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 3 || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || r.Usage.Requests != 3 || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal(e, calls, r.Quality)
	}
}

func TestReviewCorrectionCannotWeakenEvidenceOrTouchOtherScopes(t *testing.T) {
	for _, kind := range []string{"false_claim", "foreign_scope", "foreign_id", "missing_decision", "still_bad_text", "network_failure"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, checked, good := repairFixture(t)
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, _ string, _, out interface{}) (Usage, error) {
				calls++
				r := out.(*ReviewOutput)
				r.Decisions = []ReviewDecision{good}
				switch kind {
				case "false_claim":
					r.Decisions[0].TransferClaims = append([]TransferClaim{}, good.TransferClaims...)
					r.Decisions[0].TransferClaims[0].FromAfter = "31"
				case "foreign_scope":
					r.BusinessDecisions = []BusinessDecision{{ID: "foreign"}}
				case "foreign_id":
					r.Decisions[0].ID = "foreign"
				case "missing_decision":
					r.Decisions = nil
				case "still_bad_text":
					r.Decisions = first.Decisions
				case "network_failure":
					return Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}, fmt.Errorf("MODEL_UNAVAILABLE_OR_TIMEOUT")
				}
				return Usage{Requests: 1, InputTokens: 50, OutputTokens: 20, CostKnownUSD: true}, nil
			}
			updated, e := s.repairReview(context.Background(), original, first, checked, nil)
			if e != nil || calls != 1 || string(JSON(updated)) != string(JSON(checked)) || s.r.Quality.ReviewRepair.Status == "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || len(s.r.Quality.Calls) != 2 {
				t.Fatal(e, updated, s.r.Quality.ReviewRepair)
			}
			s.repairReview(context.Background(), original, first, checked, nil)
			if calls != 1 {
				t.Fatal("failed correction retried")
			}
		})
	}
}

func TestReviewCorrectionHonorsCancellationUnknownUsageAndBudget(t *testing.T) {
	for _, kind := range []string{"cancelled", "unknown_usage", "budget", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, checked, _ := repairFixture(t)
			calls := 0
			s.caller = func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
				calls++
				return Usage{}, fmt.Errorf("must not call")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "cancelled":
				cancel()
			case "unknown_usage":
				s.r.Quality.Calls[0].Usage.CostKnownUSD = false
			case "budget":
				if e := os.WriteFile(filepath.Join(s.store.Root, "budget.json"), []byte(`{"requests":300}`), 0600); e != nil {
					t.Fatal(e)
				}
			case "disabled":
				s.q.DisableReviewRepairForEvaluation = true
			}
			updated, _ := s.repairReview(ctx, original, first, checked, nil)
			if calls != 0 || len(s.r.Quality.Calls) != 1 || string(JSON(updated)) != string(JSON(checked)) {
				t.Fatal("request sent or first decision changed", kind)
			}
		})
	}
}

func TestReviewCorrectionCanFillMissingIDWithoutReplacingOthers(t *testing.T) {
	s, original, _, _, good := repairFixture(t)
	pre := *good.Patch.Preconditions
	original[0].Draft.Preconditions = pre
	original[0].Original = original[0].Draft
	second := original[0]
	second.ID = "two"
	original = append(original, second)
	firstDecision := good
	firstDecision.Disposition = "accept"
	firstDecision.Patch = nil
	first := ReviewOutput{Decisions: []ReviewDecision{firstDecision}}
	checked, e := applyReview(s.source, original, first, s.r.Quality.SDK)
	if e == nil {
		t.Fatal("fixture not incomplete")
	}
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		candidates := in.(map[string]interface{})["candidates"].([]map[string]interface{})
		if len(candidates) != 1 || candidates[0]["candidate_id"] != "two" {
			t.Fatal("valid candidate was resubmitted")
		}
		d := firstDecision
		d.ID = "two"
		out.(*ReviewOutput).Decisions = []ReviewDecision{d}
		return Usage{Requests: 1, InputTokens: 5, OutputTokens: 5, CostKnownUSD: true}, nil
	}
	updated, e := s.repairReview(context.Background(), original, first, checked, e)
	if e != nil || len(updated) != 2 || updated[0].Disposition != "accept" || updated[1].Disposition != "accept" || string(JSON(updated[0].Proposal)) != string(JSON(firstDecision)) || s.r.Quality.ReviewRepair.InitialBindingError != "REVIEW_INCOMPLETE" {
		t.Fatal(e, updated)
	}
}
