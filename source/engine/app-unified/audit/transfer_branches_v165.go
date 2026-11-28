package audit

import "fmt"

// A branch packet scopes an example to its own path conditions. It is derived
// from the closed source kernel, not a vulnerability label or ledger execution.
type TransferBranchPacket struct {
	FactID           string                  `json:"fact_id"`
	CandidateIDs     []string                `json:"candidate_ids,omitempty"`
	Branches         []TransferBranchWitness `json:"branches"`
	RejectedNegative *TransferCase           `json:"negative_amount_can_fail_funds_guard,omitempty"`
	Scope            string                  `json:"scope"`
}

type TransferBranchWitness struct {
	Kind          string       `json:"kind"`
	Preconditions string       `json:"preconditions_for_this_branch_only"`
	Witness       TransferCase `json:"conditional_source_witness"`
}

func transferBranchPackets(s Snapshot, candidates []CandidateRecord) []TransferBranchPacket {
	out := []TransferBranchPacket{}
	seen := map[string]bool{}
	for _, c := range candidates {
		for _, t := range transfersForFinding(s, c.Draft) {
			if seen[t.ID] {
				continue
			}
			seen[t.ID] = true
			v := t.Symbols
			p := TransferBranchPacket{FactID: t.ID, Branches: []TransferBranchWitness{}, Scope: "64位native int的条件源码效果；不是实际SDK执行或链上状态可达证明，其他位宽另行验证。分支条件分别适用，不得合并为全局前提。"}
			common := fmt.Sprintf("64位native int；金额与余额均成功解析，当前源码全部前置检查通过，SDK两次读取和两次写入均成功；%s!=%s", v["sender_key"], v["receiver_key"])
			for _, r := range t.Cases {
				if r.Bits != 64 || !r.Parsed || !r.Allows || r.SameAccount {
					continue
				}
				if r.Amount == "-10" && !r.Wrap {
					p.Branches = append(p.Branches, TransferBranchWitness{Kind: "negative_amount_path", Preconditions: fmt.Sprintf("%s；%s<0；%s>=%s；本次有符号整数运算不发生回绕。", common, v["amount"], v["sender_balance"], v["amount"]), Witness: r})
				}
				if r.Amount == "10" && r.Wrap {
					p.Branches = append(p.Branches, TransferBranchWitness{Kind: "nonnegative_receiver_overflow", Preconditions: fmt.Sprintf("%s；%s>=0；%s>=%s；接收方%s+%s超出有符号整数上界并发生回绕。本分支不要求无回绕。", common, v["amount"], v["sender_balance"], v["amount"], v["receiver_balance"], v["amount"]), Witness: r})
				}
			}
			r := t.kernel.evaluate(64, "-200", "40", "-100", false)
			if r.Parsed && !r.Allows && r.RejectedBy == "insufficient_balance" {
				p.RejectedNegative = &r
			}
			if len(p.Branches) > 0 {
				out = append(out, p)
			}
		}
	}
	return out
}

const transferBranchReviewContract = ` Branch packets scope source witnesses; they do not label business intent. Check the FINAL retained finding (draft plus any patch), not just your basis. If the draft has false statements, accept is forbidden even when your basis corrects them: use revise and patch every affected field. If both negative movement and nonnegative overflow are retained, use separately labeled clauses in BOTH reason and preconditions: “负金额分支：...” and “非负金额上溢分支：...”. The negative branch requires the balance guard, different keys, successful parses/reads/BOTH writes and no signed wrap; the overflow branch requires nonnegative amount, a passing balance guard, different keys, successful parses/reads/BOTH writes and an actual wrapping receiver sum. Do not place no-wrap ahead of both branches as a global condition. Use “本次有符号整数运算不发生回绕”; “无符号整数回绕” changes the integer type and is wrong. Negative amount alone does not make the funds comparison always false. Rejecting or allowing zero/positive amounts is a business-policy choice, not a source-established requirement unless declared. Preserve existing SDK error handling and avoid claiming a patch was executed. Return the existing review schema without new output fields. `
