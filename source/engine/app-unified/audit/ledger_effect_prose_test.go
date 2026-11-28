package audit

import "testing"

func TestLedgerEffectProseBoundary(t *testing.T) {
	s := Snapshot{runtimePolarity215: true}
	cases := []struct {
		name, text string
		want       bool
	}{
		{"write_claim", "随后执行保存函数写入账本。", true},
		{"nil_not_commit", "PutState 返回 nil 后状态已经持久化。", true},
		{"remote_commit", "输入通过检查后，状态已提交到账本。", true},
		{"merged_effect", "超出原区间的输入仍被接受并持久化。", true},
		{"contrast_in_separate_clause", "只能说明到达 SDK 写调用，状态已经持久化。", true},
		{"write_attempt", "源码最多证明尝试写入账本。", false},
		{"unobserved", "只能确认 SDK 返回 nil，不能证明写入账本。", false},
		{"plain_call", "继续执行到 PutState 调用。成功响应还需错误为 nil。", false},
		{"ordinary_requirement", "业务要求在写入账本之前校验输入。", false},
		{"quoted_criticism", "“状态已写入账本”的断言缺少运行时证据。", false},
		{"counterfactual", "假设部署系统已持久化结果，这只是单独的运行时条件。", false},
		{"explicit_hedge", "结果可能实际写入账本，但源码没有交易回执。", false},
		{"program_effect_scope", "调用路径、SDK结果及实际落账须另外核验。", false},
		{"separate_verification", "真实 SDK 返回值与实际提交到账本仍需单独验证。", false},
		{"completion_before_verification", "该状态已经落账须另行核验凭据。", true},
		{"verification_after_completion", "结果实际落账，须另外核验凭据。", true},
		{"new_claim_after_verification_clause", "实际落账须另外核验。随后成功上链。", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range []struct {
				field string
				f     Finding
				basis string
			}{{"reason", Finding{Reason: tc.text}, ""}, {"preconditions", Finding{Preconditions: tc.text}, ""}, {"basis", Finding{}, tc.text}} {
				got := ledgerEffectProseFailures(s, v.f, v.basis)
				if (len(got) > 0) != tc.want || tc.want && (len(got) != 1 || got[0].Field != v.field || got[0].Check != ledgerEffectNotObserved) {
					t.Errorf("unexpected %s disposition: %v", v.field, got)
				}
			}
		})
	}
	if got := ledgerEffectProseFailures(s, Finding{Suggestion: "核对交易回执后确认是否已写入账本。"}, ""); len(got) != 0 {
		t.Fatal("proposal scope should be unchanged")
	}
}
