package audit

import (
	"strings"
	"testing"
)

func TestV177NegativeConclusionRequiresWithdrawal(t *testing.T) {
	f := Finding{Category: "CM-G01", Reason: "time.Now仅进入log.Print，不构成共识不确定性。"}
	if len(reviewConclusionChecks(f, ReviewDecision{Disposition: "accept", Basis: "符合CM-G01的排除条件（仅日志用途）。"})) == 0 {
		t.Fatal("benign explanation accepted as risk")
	}
}

func TestV177QuotedLocationCorrectionIsNotNewAssertion(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	index := buildReviewBounds(s)
	f := Finding{Category: "CM-G02", Evidence: index.forwards[0].caller}
	basis := "原建议中“保留save中PutState的错误检查”表述有误：save仅转发，实际检查在record。"
	if got := reviewBoundFieldFailures(s, f, basis); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestV177ExpressionTailIsNotEmptyValueCase(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: "历史参与写入。", Preconditions: `此前调用过，结果为prior+":"+raw。`}
	if got := emptyValueFieldFailures(s, f, ""); !strings.Contains(string(JSON(got)), "EMPTY_GLOBAL_VALUE_CASE_NOT_EXPLAINED") {
		t.Fatal(got)
	}
}

func TestV177NumericListExplicitRangeRejection(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	f.Reason = "超出范围的输入（如256、346、384）均被范围检查拒绝，不构成绕过。"
	if got := factualChecks(s, f); len(got) != 0 {
		t.Fatal(got)
	}
}
