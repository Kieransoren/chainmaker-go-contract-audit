package audit

import (
	"strings"
	"testing"
)

func TestBusinessReviewPromptOnlyUsesSuppliedScope(t *testing.T) {
	if qualityReviewPrompt(true) != reviewContract {
		t.Fatal("existing business prompt changed")
	}
	if !strings.HasSuffix(qualityReviewPrompt(false), noBusinessReviewContract) {
		t.Fatal("no-business output scope missing")
	}
	if _, err := applyBusinessReview(Snapshot{}, nil, []BusinessDecision{{ID: "BIZ-R01", Disposition: "candidate_violation"}}, SDKReference{}); err == nil {
		t.Fatal("foreign business item silently dropped")
	}
}

func TestSecurityReviewOmitsUnrelatedClaimExamples(t *testing.T) {
	permission := CandidateRecord{Draft: Finding{Category: "CM-G06"}}
	reentry := CandidateRecord{Draft: Finding{Category: "CM-G07"}}
	numeric := CandidateRecord{Draft: Finding{Category: "CM-G05"}}
	global := CandidateRecord{Draft: Finding{Category: "CM-G03"}}
	t.Run("security-only", func(t *testing.T) {
		prompt := qualityReviewPromptForCandidates(false, false, []CandidateRecord{permission, reentry})
		if !strings.Contains(prompt, securityReviewClaimContract) {
			t.Fatal("security-only review omitted the empty structured claim requirement")
		}
		for _, unused := range []string{"safe_narrowing_range", "copied ID", "assignment_before_state_call", "from_balance", "unique_key_total_before"} {
			if strings.Contains(prompt, unused) {
				t.Fatalf("security-only review included an unused claim example: %q", unused)
			}
		}
		if !strings.Contains(prompt, "Accept means the finding's category and ALL THREE TEXT FIELDS are supported") ||
			!strings.HasSuffix(prompt, noBusinessReviewContract) {
			t.Fatal("decision and no-business constraints changed")
		}
	})
	t.Run("with-business", func(t *testing.T) {
		prompt := qualityReviewPromptForCandidates(true, false, []CandidateRecord{permission})
		if !strings.Contains(prompt, securityReviewClaimContract) || !strings.Contains(prompt, businessCauseContract) || strings.HasSuffix(prompt, noBusinessReviewContract) {
			t.Fatal("the supplied business review contract was lost")
		}
	})
	t.Run("with-transfer-topics", func(t *testing.T) {
		prompt := qualityReviewPromptForCandidates(false, true, []CandidateRecord{permission})
		if !strings.Contains(prompt, transferFactsContract) || !strings.Contains(prompt, transferReviewContract) {
			t.Fatal("applicable transfer guidance was removed")
		}
	})
	t.Run("mixed-and-empty", func(t *testing.T) {
		for _, records := range [][]CandidateRecord{nil, {permission, numeric}, {reentry, global}} {
			if qualityReviewPromptForCandidates(false, false, records) != qualityReviewPrompt(false) {
				t.Fatal("existing claim instructions changed for a mixed or empty review")
			}
		}
	})
}
