package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bindingFixture197(t *testing.T, kind string) (*unifiedSession, []CandidateRecord, ReviewOutput, ReviewDecision, error) {
	t.Helper()
	s, original, _, _, good := repairFixture(t)
	original[0].Draft.Preconditions = *good.Patch.Preconditions
	original[0].Original = original[0].Draft
	good.Disposition = "accept"
	good.Patch = nil
	bad := good
	if kind == "foreign_id" {
		bad.ID = "foreign-source-id"
	} else if kind == "unexpected_patch" {
		text := original[0].Draft.Suggestion
		bad.Patch = &ReviewPatch{Suggestion: &text}
	} else {
		t.Fatal(kind)
	}
	first := ReviewOutput{Decisions: []ReviewDecision{bad}}
	_, err := applyReview(s.source, original, first, s.r.Quality.SDK)
	if err == nil {
		t.Fatal("fixture did not reproduce parsed binding failure")
	}
	s.r.Quality.Calls[0].RawOutput = string(JSON(first))
	s.r.Quality.Calls[0].RequestSHA = Hash([]byte("known original HTTP body for local caller fixture"))
	s.r.Quality.Semantics = "UNREVIEWED"
	s.r.Quality.FixVerification = "NOT_TESTED"
	return s, original, first, good, err
}
func TestV197ParsedBindingWitnessNeverRemapsOriginalOutput(t *testing.T) {
	for _, kind := range []string{"foreign_id", "unexpected_patch"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, _, err := bindingFixture197(t, kind)
			before := string(JSON(first))
			w := s.bindingRecovery197(original, first, err)
			if w == nil || w.Policy != ReviewBindingRecoveryPolicy197 || w.Actor != "HOST_SOURCE_VERIFIER" || w.SourceDigest != s.source.Digest || len(w.CandidateIDs) != 1 || w.CandidateIDs[0] != "one" || len(w.Rejected) != 1 || w.ResponseSHA != Hash([]byte(s.r.Quality.Calls[0].RawOutput)) || w.RequestSHA != s.r.Quality.Calls[0].RequestSHA {
				t.Fatal("missing immutable binding witness", w)
			}
			if string(JSON(first)) != before || w.Rejected[0].ID != first.Decisions[0].ID {
				t.Fatal("original foreign ID/patch silently canonicalized")
			}
		})
	}
}
func TestV197ParsedBindingErrorsUseExactlyOneRevalidatedCorrection(t *testing.T) {
	for _, kind := range []string{"foreign_id", "unexpected_patch"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, good, err := bindingFixture197(t, kind)
			before := string(JSON(first))
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				data := in.(map[string]interface{})
				if data["decision_binding_recovery"] == nil || !strings.Contains(string(JSON(data)), ReviewBindingRecoveryPolicy197) || !strings.Contains(prompt, "accept has no patch") {
					t.Fatal("binding failure protocol absent")
				}
				items := data["candidates"].([]map[string]interface{})
				if len(items) != 1 || items[0]["candidate_id"] != "one" {
					t.Fatal("foreign candidate promoted", items)
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{good}
				return Usage{Requests: 1, InputTokens: 5, OutputTokens: 5, CostKnownUSD: true, CostEstimateUSD: .002}, nil
			}
			updated, e := s.repairReview(context.Background(), original, first, nil, err)
			if e != nil || calls != 1 || len(updated) != 1 || updated[0].Disposition != "accept" || len(updated[0].Checks) != 0 {
				t.Fatal("source checks not recovered", e, calls, updated)
			}
			trace := s.r.Quality.ReviewRepair
			if trace == nil || trace.BindingRecovery197 == nil || trace.InitialBindingError != err.Error() || string(JSON(trace.InitialOutput)) != before || trace.CallsAdded != 1 || trace.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" {
				t.Fatal("initial failure/provenance lost", trace)
			}
			s.repairReview(context.Background(), original, first, nil, err)
			if calls != 1 || s.r.Usage.Requests != 2 {
				t.Fatal("second correction or billing count lost")
			}
			if s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
				t.Fatal("repair promoted to semantic/patch approval")
			}
		})
	}
}
func TestV197BindingRecoveryMustRejectUnsafeEligibility(t *testing.T) {
	for _, kind := range []string{"legacy", "unbound_evidence", "duplicate_original_id", "missing_request_hash", "missing_raw_output", "provider_error", "usage_unknown", "no_calls", "unknown_binding_error", "not_live", "already_repaired", "too_many_originals"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, _, err := bindingFixture197(t, "foreign_id")
			switch kind {
			case "legacy":
				s.q.LegacyReviewBindingRecoveryForEvaluation = true
			case "unbound_evidence":
				original[0].Draft.Evidence.Quote = "not source"
			case "duplicate_original_id":
				original = append(original, original[0])
			case "missing_request_hash":
				s.r.Quality.Calls[0].RequestSHA = ""
			case "missing_raw_output":
				s.r.Quality.Calls[0].RawOutput = ""
			case "provider_error":
				s.r.Quality.Calls[0].Error = "MODEL_HTTP_503"
			case "usage_unknown":
				s.r.Quality.Calls[0].Usage.CostKnownUSD = false
			case "no_calls":
				s.r.Quality.Calls = nil
			case "unknown_binding_error":
				err = fmt.Errorf("REVIEW_TEXT_INVALID")
			case "not_live":
				s.q.Model.Kind = "off"
			case "already_repaired":
				s.r.Quality.ReviewRepair = &ReviewRepairTrace{Status: "MODEL_FAILED"}
			case "too_many_originals":
				for i := 0; i < 9; i++ {
					c := original[0]
					c.ID = fmt.Sprint(i)
					original = append(original, c)
				}
			}
			if w := s.bindingRecovery197(original, first, err); w != nil {
				t.Fatal("unsafe recovery eligible", kind, w)
			}
		})
	}
}
func TestV197BindingCorrectionRetainsAllFailureAndBudgetGuards(t *testing.T) {
	for _, kind := range []string{"foreign_id", "unexpected_patch", "false_claim", "foreign_scope", "network_failure", "cancelled", "budget", "oversize_context"} {
		t.Run(kind, func(t *testing.T) {
			s, original, first, good, err := bindingFixture197(t, "foreign_id")
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "cancelled":
				cancel()
			case "budget":
				if e := os.WriteFile(filepath.Join(s.store.Root, "budget.json"), []byte(`{"requests":300}`), 0600); e != nil {
					t.Fatal(e)
				}
			case "oversize_context":
				original[0].Draft.Reason = strings.Repeat("large source-bound context ", 2500)
			}
			s.caller = func(_ context.Context, _ ModelConfig, _ string, _, out interface{}) (Usage, error) {
				calls++
				reply := out.(*ReviewOutput)
				reply.Decisions = []ReviewDecision{good}
				switch kind {
				case "foreign_id":
					reply.Decisions[0].ID = "foreign-again"
				case "unexpected_patch":
					text := original[0].Draft.Suggestion
					reply.Decisions[0].Patch = &ReviewPatch{Suggestion: &text}
				case "false_claim":
					reply.Decisions[0].TransferClaims = append([]TransferClaim{}, good.TransferClaims...)
					reply.Decisions[0].TransferClaims[0].FromAfter = "not source result"
				case "foreign_scope":
					reply.BusinessDecisions = []BusinessDecision{{ID: "foreign-business"}}
				case "network_failure":
					return Usage{Requests: 1, InputTokens: -1, OutputTokens: -1}, fmt.Errorf("MODEL_UNAVAILABLE_OR_TIMEOUT")
				}
				return Usage{Requests: 1, InputTokens: 5, OutputTokens: 5, CostKnownUSD: true}, nil
			}
			updated, e := s.repairReview(ctx, original, first, nil, err)
			wantCalls := 1
			if kind == "cancelled" || kind == "budget" || kind == "oversize_context" {
				wantCalls = 0
			}
			if e == nil || len(updated) != 0 || calls != wantCalls {
				t.Fatal("invalid correction promoted", kind, e, calls, updated)
			}
			s.repairReview(ctx, original, first, nil, err)
			if calls != wantCalls {
				t.Fatal("failed repair retried")
			}
		})
	}
}
