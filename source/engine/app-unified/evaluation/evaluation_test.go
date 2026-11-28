package evaluation

import (
	"byns/audit/audit"
	"testing"
)

func TestOneToOneMatchingAndFailures(t *testing.T) {
	s := Sample{Defect: true, Category: "CM-G01", Evidence: &Span{Start: 10, End: 20}}
	f := audit.Finding{Category: "CM-G01", Evidence: audit.Evidence{File: "main.go", Start: 12, End: 19}}
	if c := Score(s, []audit.Finding{f, f}); c.TP != 1 || c.FP != 1 || c.FN != 0 {
		t.Fatal(c)
	}
	if c := Score(s, nil); c.FN != 1 {
		t.Fatal(c)
	}
	s.Defect = false
	if c := Score(s, []audit.Finding{f}); c.FP != 1 || c.TP != 0 {
		t.Fatal(c)
	}
	if metrics(Counts{}).Precision != nil {
		t.Fatal("zero denominator fabricated")
	}
}

func TestFalsePositiveAttributedToPredictedCategory(t *testing.T) {
	s := Sample{Defect: true, Category: "CM-G01", Evidence: &Span{Start: 1, End: 3}}
	by := CategoryScores(s, []audit.Finding{{Category: "CM-G02", Evidence: audit.Evidence{File: "main.go", Start: 1, End: 3}}})
	if by["CM-G01"].FN != 1 || by["CM-G02"].FP != 1 || by["CM-G01"].FP != 0 {
		t.Fatal(by)
	}
}
