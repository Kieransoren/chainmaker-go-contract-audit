package audit

import (
	"strings"
	"testing"
)

func TestTransferBranchPacketsBindConditionsToSource(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence}
	p := transferBranchPackets(s, []CandidateRecord{{Draft: f}, {Draft: f}})
	if len(p) != 1 || p[0].FactID != tr.ID || len(p[0].Branches) != 2 {
		t.Fatal(p)
	}
	if p[0].RejectedNegative == nil || p[0].RejectedNegative.Allows || p[0].RejectedNegative.RejectedBy != "insufficient_balance" {
		t.Fatal(p)
	}
	for _, b := range p[0].Branches {
		r := tr.kernel.evaluate(b.Witness.Bits, b.Witness.From, b.Witness.To, b.Witness.Amount, b.Witness.SameAccount)
		if !r.Allows || string(JSON(r)) != string(JSON(b.Witness)) {
			t.Fatal(b)
		}
		for _, symbol := range []string{tr.Symbols["sender_balance"], tr.Symbols["amount"], tr.Symbols["sender_key"], tr.Symbols["receiver_key"]} {
			if !strings.Contains(b.Preconditions, symbol) {
				t.Fatal(symbol, b)
			}
		}
		if b.Kind == "negative_amount_path" && (r.Wrap || !explicitTransferNoWrap(b.Preconditions)) {
			t.Fatal(b)
		}
		if b.Kind == "nonnegative_receiver_overflow" && (!r.Wrap || !strings.Contains(b.Preconditions, tr.Symbols["amount"]+">=0")) {
			t.Fatal(b)
		}
	}
}

func TestTransferBranchPacketsDoNotInventRejectedPaths(t *testing.T) {
	for _, safe := range []bool{false, true} {
		s := transferFixture(t, transferTestSource(safe, false))
		tr := buildTransferTraces(s)[0]
		p := transferBranchPackets(s, []CandidateRecord{{Draft: Finding{Category: "CM-G05", Evidence: tr.Evidence}}})
		if safe && len(p) != 0 {
			t.Fatal("fully guarded source has no supported bad branch", p)
		}
		if len(transferBranchPackets(s, nil)) != 0 || len(transferBranchPackets(s, []CandidateRecord{{Draft: Finding{Category: "CM-G04", Evidence: tr.Evidence}}})) != 0 {
			t.Fatal("foreign candidate gained packets")
		}
	}
	// Sign-only rejection leaves overflow available, not negative movement.
	src := strings.Replace(transferTestSource(false, false), "if senderBalance<amount", "if amount<0{return sdk.Error(\"negative\")};if senderBalance<amount", 1)
	s := transferFixture(t, src)
	tr := buildTransferTraces(s)[0]
	p := transferBranchPackets(s, []CandidateRecord{{Draft: Finding{Category: "CM-G05", Evidence: tr.Evidence}}})
	if len(p) != 1 || len(p[0].Branches) != 1 || p[0].Branches[0].Kind != "nonnegative_receiver_overflow" || p[0].RejectedNegative != nil {
		t.Fatal(p)
	}
}
