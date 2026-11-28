package audit

import (
	"testing"
)

func topicClaim(c TransferTopicCheck) TransferClaim {
	r := c.Witness
	kind := "same_account_effect"
	if c.Topic == "negative_initial_balance" {
		kind = "negative_initial_balance_path"
	}
	return TransferClaim{FactID: c.FactID, Kind: kind, Bits: r.Bits, From: r.From, To: r.To, Amount: r.Amount, SameAccount: r.SameAccount, Allows: boolRef(r.Allows), Wrap: boolRef(r.Wrap), FromAfter: r.FromAfter, ToAfter: r.ToAfter, TotalBefore: r.TotalBefore, TotalAfter: r.TotalAfter}
}
func TestTransferTopicClaimsAreBoundToSpecificEffect(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	checks := buildTransferTopicChecks(s)
	if len(checks) != 2 {
		t.Fatal(checks)
	}
	decisions := []TransferTopicDecision{}
	for _, c := range checks {
		claim := topicClaim(c)
		d := TransferTopicDecision{ID: c.ID, Disposition: "conditional_effect", Basis: "限定源码状态变化", Preconditions: "解析和读写成功，不溢出；业务规则待确认", Suggestion: "保持读写错误处理，按确认后的业务规则拒绝无效输入", Claim: &claim}
		decisions = append(decisions, d)
		if !verifyTransferTopicClaim(s, c, d) {
			t.Fatal(c, d)
		}
	}
	if got, e := applyTransferTopicReview(s, checks, decisions); e != nil || got[0].Status != "CONDITIONAL_EFFECT_REVIEW_REQUIRED" {
		t.Fatal(got, e)
	}
	wrong := decisions[0]
	wrong.Claim = decisions[1].Claim
	if verifyTransferTopicClaim(s, checks[0], wrong) {
		t.Fatal("different topic filled by unrelated valid arithmetic")
	}
	wrong = decisions[0]
	x := *wrong.Claim
	x.TotalAfter = "999"
	wrong.Claim = &x
	if verifyTransferTopicClaim(s, checks[0], wrong) {
		t.Fatal("wrong value accepted")
	}
	if _, e := applyTransferTopicReview(s, checks, decisions[:1]); e == nil {
		t.Fatal("missing topic silently accepted")
	}
	safe := transferFixture(t, transferTestSource(true, false))
	if got := buildTransferTopicChecks(safe); len(got) != 0 {
		t.Fatal("safe guard generated a topic", got)
	}
}
