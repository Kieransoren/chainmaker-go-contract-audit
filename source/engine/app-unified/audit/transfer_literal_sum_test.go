package audit

import (
	"strings"
	"testing"
)

func TestTransferLiteralSumRejectsProseTypoWithoutRejectingWrap(t *testing.T) {
	for _, text := range []string{"int32 100+2147483642 得 -2147483644", "1+2=4"} {
		if !falseLiteralIntegerSum(text) {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"int32 10+2147483642 得 -2147483644", "20+-10=10", "9223372036854775802+10=-9223372036854775804", "100+2147483642=2147483742"} {
		if falseLiteralIntegerSum(text) {
			t.Fatal(text)
		}
	}
	s := transferFixture(t, transferTestSource(false, false))
	f := Finding{Category: "CM-G05", Evidence: buildTransferTraces(s)[0].Evidence, Reason: "int32 100+2147483642 得 -2147483644"}
	if !strings.Contains(strings.Join(transferPostTextChecks(s, f), ","), "TRANSFER_LITERAL_SUM_INCORRECT") {
		t.Fatal("prose typo missed")
	}
	if proposedUnsafeTransferBound("注意不要写成 math.MaxInt-toBal", "toBal") {
		t.Fatal("prohibition treated as advice")
	}
	if !proposedUnsafeTransferBound("不要写成 math.MaxInt-toBal；然后使用 math.MaxInt-toBal", "toBal") {
		t.Fatal("later affirmative hidden")
	}
}

func TestTransferTopicMarkdownKeepsConditionalStatusAndAdvice(t *testing.T) {
	r := Report{Quality: &QualityReport{TransferTopics: []TransferTopicCheck{{ID: "tt_test", Topic: "same_account_alias", Status: "CONDITIONAL_EFFECT_REVIEW_REQUIRED", Proposal: &TransferTopicDecision{Basis: "末次写入覆盖同一键", Preconditions: "读写成功且无回绕", Suggestion: "业务要求不同账户时拒绝相同键"}}}}}
	rendered := Markdown(r)
	for _, want := range []string{"转账专项", "CONDITIONAL_EFFECT_REVIEW_REQUIRED", "末次写入覆盖同一键", "读写成功且无回绕", "业务要求不同账户时拒绝相同键"} {
		if !strings.Contains(rendered, want) {
			t.Fatal(want, rendered)
		}
	}
}
