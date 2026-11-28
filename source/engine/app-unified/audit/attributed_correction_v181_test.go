package audit

import "testing"

func TestV181SourceBoundAttributedCorrection(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	for _, text := range []string{
		`原suggestion声称“保留save中PutState的错误检查”，与源码不符：save只是单次return转发SDK错误，真正的错误检查在调用方record的if处。`,
		`但原建议声称“保留save中PutState的错误检查”，与事实不符——save并不检查错误，仅转发，检查在record中。`,
		`原报告中「save内已检查错误」,与代码不符:save仅返回错误，实际检查位于record中。`,
	} {
		if got := reviewBoundFieldFailures(s, f, text); len(got) != 0 {
			t.Fatal(text, got)
		}
	}
}

func TestV181AttributedCorrectionRejectsWrongOrUnscopedStatements(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	for _, text := range []string{
		`原建议“save中已检查错误”并非与源码不符：save仅转发，检查在record中。`,
		`原建议“save中已检查错误”，与源码不符吗：save仅转发，检查在record中。`,
		`原建议“save中已检查错误”，与源码不符的说法有误：save仅转发，检查在record中。`,
		`“save中已检查错误”，与源码不符：save仅转发，检查在record中。`,
		`原建议“save中已检查错误”，与源码不符：other仅转发，检查在record中。`,
		`原建议“save中已检查错误”，与源码不符：save仅转发，检查在other中。`,
		`原建议“save中已检查错误”，与源码不符。save仅转发，检查在record中。`,
		`原建议“save中已检查错误”，与源码不符：save仅转发。实际检查在record中。`,
		`原建议“save中已检查错误”，与源码不符：save仅转发，检查在record中；仍须保留save中PutState的错误检查。`,
		`原建议save中已检查错误，与源码不符：save仅转发，检查在record中。`,
	} {
		if got := reviewBoundFieldFailures(s, f, text); len(got) == 0 {
			t.Fatal("unsupported occurrence hidden", text)
		}
	}
}

func TestV181LegacyAttributedCorrectionPreservesOriginalRejection(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	text := `原suggestion声称“保留save中PutState的错误检查”，与源码不符：save只是转发错误，检查在record中。`
	if len(reviewBoundFieldFailures(s, f, text)) != 0 {
		t.Fatal("new scoped correction rejected")
	}
	s.legacyAttributedCorrection = true
	if len(reviewBoundFieldFailures(s, f, text)) == 0 {
		t.Fatal("old result changed")
	}
}
