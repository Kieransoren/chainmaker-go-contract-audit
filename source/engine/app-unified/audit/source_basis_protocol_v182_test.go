package audit

import (
	"strings"
	"testing"
)

func TestV182SourceFocusedBasisOnlyForBoundCandidates(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	records := []CandidateRecord{{Draft: f}}
	base := "BASE_SCHEMA_AND_ALL_EXISTING_OBLIGATIONS"
	got := sourceFocusedReviewPrompt(s, records, base)
	if got != base+sourceFocusedBasisContract || !strings.Contains(got, "Return unresolved") || !strings.Contains(got, "case ID") {
		t.Fatal(got)
	}
	if sourceFocusedReviewPrompt(s, nil, base) != base {
		t.Fatal("unrelated review changed")
	}
}

func TestV182SourceFocusedBasisLegacyBytePreservation(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	s.legacySourceFocusedBasis = true
	if got := sourceFocusedReviewPrompt(s, []CandidateRecord{{Draft: f}}, "unchanged"); got != "unchanged" {
		t.Fatal(got)
	}
}
