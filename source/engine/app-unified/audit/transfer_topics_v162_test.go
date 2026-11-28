package audit

import "testing"

func TestTransferInitialBalanceTopicCannotUseNegativeAmount(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	var check TransferTopicCheck
	for _, c := range buildTransferTopicChecks(s) {
		if c.Topic == "negative_initial_balance" {
			check = c
		}
	}
	if check.ID == "" {
		t.Fatal("missing topic")
	}
	trace := buildTransferTraces(s)[0]
	r := trace.kernel.evaluate(64, "-5", "40", "-10", false)
	if !r.Parsed || !r.Allows || r.Wrap {
		t.Fatal("control does not establish an allowed negative-amount path", r)
	}
	claim := TransferClaim{FactID: check.FactID, Kind: "negative_initial_balance_path", Bits: r.Bits, From: r.From, To: r.To, Amount: r.Amount, SameAccount: r.SameAccount, Allows: boolRef(r.Allows), Wrap: boolRef(r.Wrap), FromAfter: r.FromAfter, ToAfter: r.ToAfter, TotalBefore: r.TotalBefore, TotalAfter: r.TotalAfter}
	if verifyTransferTopicClaim(s, check, TransferTopicDecision{Claim: &claim}) {
		t.Fatal("a negative amount filled the distinct nonnegative-amount obligation")
	}
	good := topicClaim(check)
	if !verifyTransferTopicClaim(s, check, TransferTopicDecision{Claim: &good}) {
		t.Fatal("proper isolated witness rejected")
	}
}

func TestTransferTopicProseCannotHideFalseSumBehindValidClaim(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	checks := buildTransferTopicChecks(s)
	decisions := []TransferTopicDecision{}
	for _, c := range checks {
		claim := topicClaim(c)
		decisions = append(decisions, TransferTopicDecision{ID: c.ID, Disposition: "conditional_effect", Basis: "限定源码效果", Preconditions: "读写成功且无回绕，业务要求待确认", Suggestion: "按业务要求拒绝无效账户或初始余额，保留SDK错误传播", Claim: &claim})
	}
	if _, err := applyTransferTopicReview(s, checks, decisions); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"basis", "preconditions", "suggestion"} {
		bad := append([]TransferTopicDecision{}, decisions...)
		switch field {
		case "basis":
			bad[0].Basis = "1+2=4"
		case "preconditions":
			bad[0].Preconditions = "1+2=4"
		case "suggestion":
			bad[0].Suggestion = "1+2=4"
		}
		got, err := applyTransferTopicReview(s, checks, bad)
		if err == nil || got[0].Status != "UNRESOLVED" {
			t.Fatalf("%s false prose accepted despite a correct claim: %+v", field, got)
		}
		if got[0].Proposal == nil {
			t.Fatal("original proposal lost")
		}
	}
}
