package audit

import "testing"

func TestQuotedTransferCriticismDoesNotApproveAffirmativeClaim(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"actual_repair", "原草稿将“senderBalance>=amount 对负数恒成立”表述为无条件成立，与 host 反馈矛盾，需改为在给定前置条件下成立。", false},
		{"single_quotes", "原表述‘负金额使 senderBalance>=amount 恒为真’有误。", false},
		{"quote_without_criticism", "原文“负金额使 senderBalance>=amount 恒为真”是正确的。", true},
		{"negated_criticism", "原草稿“负金额使 senderBalance>=amount 恒为真”没有错误，也不矛盾。", true},
		{"later_affirmative", "原草稿“负金额使 senderBalance>=amount 恒为真”有误；但负金额使 senderBalance>=amount 恒为真。", true},
		{"not_attributed", "“负金额使 senderBalance>=amount 恒为真”有误。", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks := transferUniversalGuardChecks(s, Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: tc.text})
			if (len(checks) > 0) != tc.blocked {
				t.Fatal(tc, checks)
			}
		})
	}
}
