package audit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func recordedBoundFinding239(t testing.TB) Finding {
	t.Helper()
	raw, err := os.ReadFile("testdata/v239/recorded-bound-advice.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Finding Finding `json:"finding"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Finding
}

func TestV239RecordedBoundNegationDoesNotRejectSafeGuard(t *testing.T) {
	f := recordedBoundFinding239(t)
	if proposedUnsafeTransferBound(f.Suggestion, "receiverBalance") {
		t.Fatal("recorded explicit exclusion of MaxInt-receiverBalance falsely rejected")
	}
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f.Evidence = trace.Evidence
	for _, c := range transferPostTextChecks(s, f) {
		if c == "TRANSFER_ADVICE_BOUND_SUBTRACTION_MAY_WRAP" {
			t.Fatal(c)
		}
	}
}

func TestV239BoundComparisonStillRejectsAffirmativeAttributedAndDoubleNegative(t *testing.T) {
	valid := recordedBoundFinding239(t).Suggestion
	for _, suffix := range []string{"; use math.MaxInt-receiverBalance", "; math.MaxInt-receiverBalance"} {
		if !proposedUnsafeTransferBound(valid+suffix, "receiverBalance") {
			t.Fatal("later positive unsafe expression hidden", suffix)
		}
	}
	// Existing prohibition and attribution regressions remain in TestV183*.
	if !proposedUnsafeTransferBound(strings.Replace(valid, "math.MaxInt-amount", "math.MaxInt-receiverBalance", 1), "receiverBalance") {
		t.Fatal("actual dangerous bound hidden by later comparison")
	}
}
