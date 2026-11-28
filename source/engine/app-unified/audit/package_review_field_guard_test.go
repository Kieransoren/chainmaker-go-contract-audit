package audit

import (
	"reflect"
	"testing"
)

func TestR84PackageFieldGuardKeepsMeaningfulRevisions(t *testing.T) {
	f := Finding{Category: "CM-G05", Origin: "RULE", Kind: "EXACT", Fact: "strconv.Atoi",
		Reason: integerParseReason, Preconditions: integerParsePremise, Suggestion: integerParseFix,
		Evidence: Evidence{Quote: "\tcount, _ := strconv.Atoi(raw)"}}
	bad := "strconv.Atoi(raw)"
	valid := "输入无法解析为整数，且后续分支继续使用此返回值。"
	var proposal = ReviewDecision{Disposition: "revise", Patch: &ReviewPatch{Reason: &f.Suggestion, Preconditions: &bad}}
	c := CandidateRecord{Original: f, Draft: f, Disposition: "revise", Proposal: &proposal}
	want := []string{packageReviewReasonIsAdvice, packageReviewPremiseIsParser}
	if checks := packageReviewFieldChecks(c); !reflect.DeepEqual(checks, want) {
		t.Fatalf("got %v, want %v", checks, want)
	}
	proposal.Patch = &ReviewPatch{Preconditions: &valid}
	if checks := packageReviewFieldChecks(c); len(checks) != 0 {
		t.Fatalf("a source-relevant condition was rejected: %v", checks)
	}
	if premiseOnlyNamesIntegerParser(f, "strconv.Atoi(other)") || premiseOnlyNamesIntegerParser(f, "strconv.Atoi(raw) == 0") {
		t.Fatal("an unbound expression was treated as the exact bare parser call")
	}
}
