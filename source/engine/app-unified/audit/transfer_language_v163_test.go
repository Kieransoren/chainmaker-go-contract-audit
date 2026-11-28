package audit

import (
	"strings"
	"testing"
)

func TestTransferLanguageHintsAreSourceBoundAndDoNotWeakenGate(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence}
	hints := transferLanguageHints(s, []CandidateRecord{{Draft: f}, {Draft: f}})
	if len(hints) != 1 || hints[0].FactID != trace.ID || hints[0].Counterexample.Allows || !hints[0].Counterexample.Parsed || hints[0].Counterexample.RejectedBy != "insufficient_balance" {
		t.Fatal(hints)
	}
	for _, symbol := range []string{trace.Symbols["sender_balance"], trace.Symbols["amount"], trace.Symbols["sender_key"], trace.Symbols["receiver_key"]} {
		if !strings.Contains(hints[0].NegativeBranchPreconditions, symbol) {
			t.Fatal(symbol, hints)
		}
	}
	if explicitTransferNoWrap("无符号整数回绕") {
		t.Fatal("unsigned is still not absence of signed wrap")
	}
	if !explicitTransferNoWrap(hints[0].NegativeBranchPreconditions) {
		t.Fatal("canonical Chinese wording not recognized")
	}
	safe := transferFixture(t, transferTestSource(true, false))
	tr := buildTransferTraces(safe)[0]
	if len(transferLanguageHints(safe, []CandidateRecord{{Draft: Finding{Category: "CM-G05", Evidence: tr.Evidence}}})) != 0 {
		t.Fatal("sign-rejected source wrongly got a funds-check counterexample")
	}
	if len(transferLanguageHints(s, nil)) != 0 {
		t.Fatal("unrelated review changed")
	}
}
