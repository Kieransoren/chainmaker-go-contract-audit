package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestTransferExplicitFalseUniversalGuardIsRejected(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	from, a := tr.Symbols["sender_balance"], tr.Symbols["amount"]
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: fmt.Sprintf("此外 %s 为负时 %s<%s 恒不成立，发送方余额增加。", a, from, a)}
	if !strings.Contains(strings.Join(transferPostTextChecks(s, f), ","), "TRANSFER_NEGATIVE_AMOUNT_UNIVERSAL_GUARD_CONTRADICTED") {
		t.Fatal("false generalization accepted")
	}
}

func TestTransferUniversalCheckPreservesFiniteAndNegatedControls(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	from, a := tr.Symbols["sender_balance"], tr.Symbols["amount"]
	for _, text := range []string{
		fmt.Sprintf("不能说 %s 为负时 %s<%s 恒不成立", a, from, a),
		fmt.Sprintf("当 %s>=%s 且 %s 为负时 %s<%s 恒为假", from, a, a, from, a),
		fmt.Sprintf("例如 %s=20 且 %s 为负时 %s<%s 恒不成立", from, a, from, a),
	} {
		if len(transferUniversalGuardChecks(s, Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: text})) != 0 {
			t.Fatal(text)
		}
	}
	text := fmt.Sprintf("不能说 %s 为负时 %s<%s 恒为假；但 %s 为负时 %s<%s 恒为假", a, from, a, a, from, a)
	if len(transferUniversalGuardChecks(s, Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: text})) != 1 {
		t.Fatal("later affirmative clause hidden")
	}
	safe := transferFixture(t, transferTestSource(true, false))
	st := buildTransferTraces(safe)[0]
	if len(transferUniversalGuardChecks(safe, Finding{Category: "CM-G05", Evidence: st.Evidence, Reason: text})) != 0 {
		t.Fatal("source rejected negative input earlier; conditional funds witness inapplicable")
	}
}
