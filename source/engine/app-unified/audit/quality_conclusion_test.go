package audit

import "testing"

func TestReviewConclusionContradiction(t *testing.T) {
	for _, tc := range []struct {
		name, disposition, reason, basis string
		blocked                          bool
	}{
		{"observed log-only error", "accept", "时间仅进入日志，不构成账本非确定性影响", "符合 CM-G01 的排除条件", true},
		{"category denial", "accept", "本地时钟进入账本", "不构成 CM-G01", true},
		{"revision keeps contradiction", "revise", "不构成已确认漏洞", "保留提示", true},
		{"legitimate withdrawal", "withdraw", "不构成CM-G01", "只用于日志", false},
		{"ordinary positive", "accept", "本地时间进入写入值", "PutState 错误已检查但不能消除时间依赖", false},
		{"defined overflow", "accept", "不是未定义行为，回绕后写入负余额", "缺少加法上界检查", false},
		{"no invented API", "accept", "不存在该 SDK 方法的说法不正确，实际使用 PutState", "丢弃 error", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reviewConclusionChecks(Finding{Category: "CM-G01", Reason: tc.reason}, ReviewDecision{Disposition: tc.disposition, Basis: tc.basis})
			if (len(got) > 0) != tc.blocked {
				t.Fatalf("checks=%v", got)
			}
		})
	}
}
