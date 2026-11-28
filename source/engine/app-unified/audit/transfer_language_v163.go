package audit

import "fmt"

type TransferLanguageHint struct {
	FactID                      string       `json:"fact_id"`
	NegativeBranchPreconditions string       `json:"negative_branch_preconditions"`
	Counterexample              TransferCase `json:"negative_amount_does_not_imply_funds_pass"`
	Wording                     string       `json:"wording"`
}

// Derive a real rejected input from the current source kernel. This is not a
// private label, executed contract or permission to repair the model's text.
func transferLanguageHints(s Snapshot, candidates []CandidateRecord) []TransferLanguageHint {
	out := []TransferLanguageHint{}
	seen := map[string]bool{}
	for _, c := range candidates {
		for _, trace := range transfersForFinding(s, c.Draft) {
			if seen[trace.ID] {
				continue
			}
			seen[trace.ID] = true
			r := trace.kernel.evaluate(64, "-200", "40", "-100", false)
			if !r.Parsed || r.Allows || r.RejectedBy != "insufficient_balance" {
				continue
			}
			v := trace.Symbols
			out = append(out, TransferLanguageHint{FactID: trace.ID, NegativeBranchPreconditions: fmt.Sprintf("%s>=%s；%s!=%s；金额和余额均成功解析；SDK两次读取与两次写入均成功；本次有符号整数运算不发生回绕。", v["sender_balance"], v["amount"], v["sender_key"], v["receiver_key"]), Counterexample: r, Wording: "负金额方向反转与非负金额上溢分别列前提。请使用‘本次有符号整数运算不发生回绕’，不要写‘无符号回绕’或‘无符号整数回绕’。负金额本身不保证余额条件成立，必须显式要求余额条件；上面的拒绝例就是反例。仅在源码和所述分支支持时修订普通候选的前提，保留原始提案和SDK错误处理。"})
		}
	}
	return out
}
