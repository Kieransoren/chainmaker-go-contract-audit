package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestEquivalentNegativeFundsUniversalsNeedActualConditions(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	f, a := tr.Symbols["sender_balance"], tr.Symbols["amount"]
	for _, claim := range []string{f + "<" + a + " 恒为假", a + ">" + f + " 恒不成立", f + ">=" + a + " 对负数恒成立", a + "<=" + f + " 恒为真"} {
		text := "负金额分支：" + claim + "。"
		if len(transferUniversalGuardChecks(s, Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: text})) != 1 {
			t.Fatal(text)
		}
		for _, prefix := range []string{"不能说 ", fmt.Sprintf("当 %s>=%s 且 ", f, a), f + "=20且 "} {
			if len(transferUniversalGuardChecks(s, Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: prefix + text})) != 0 {
				t.Fatal(prefix, text)
			}
		}
	}
}

func TestReverseMovementRequiresBothOperationsNotToWrap(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	tr := buildTransferTraces(s)[0]
	v := tr.Symbols
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: "负金额分支可导致余额反向移动。"}
	for _, expr := range []string{v["sender_balance"] + "-" + v["amount"], v["receiver_balance"] + "+" + v["amount"]} {
		f.Preconditions = "负金额分支：" + expr + " 不发生有符号回绕。"
		if !strings.Contains(strings.Join(transferScopedTextChecks(s, f), ","), "TRANSFER_BOTH_OPERATIONS_NOWRAP_UNSPECIFIED") {
			t.Fatal(f)
		}
	}
	for _, text := range []string{
		"负金额分支：本次有符号整数运算不发生回绕。",
		v["sender_balance"] + "-" + v["amount"] + " 与 " + v["receiver_balance"] + "+" + v["amount"] + " 均不发生有符号回绕。",
		v["sender_balance"] + "-" + v["amount"] + " 不发生回绕；" + v["receiver_balance"] + "+" + v["amount"] + " 不发生回绕。",
	} {
		f.Preconditions = text
		if len(transferScopedTextChecks(s, f)) != 0 {
			t.Fatal(f)
		}
	}
}

func TestClaimedSignGuardMustBePresentInSource(t *testing.T) {
	for _, safe := range []bool{false, true} {
		s := transferFixture(t, transferTestSource(safe, false))
		tr := buildTransferTraces(s)[0]
		f := Finding{Category: "CM-G05", Evidence: tr.Evidence, Preconditions: "amount>=0 且已通过非负校验；SDK读取和写入成功。"}
		checks := transferScopedTextChecks(s, f)
		if (len(checks) == 0) != safe {
			t.Fatal(safe, checks)
		}
		f.Preconditions = "选取 amount>=0 的见证；SDK读取和写入成功。"
		if len(transferScopedTextChecks(s, f)) != 0 {
			t.Fatal("chosen input was confused with implemented guard")
		}
	}
}

func TestProvedNegativeBranchDenialDoesNotRequireReversePreconditions(t *testing.T) {
	src := strings.Replace(transferTestSource(false, false), "if senderBalance<amount", "if amount<0{return sdk.Error(\"negative\")};if senderBalance<amount", 1)
	s := transferFixture(t, src)
	tr := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence, Reason: "接收方加法缺少上界检查。负金额分支被 amount<0 拒绝，不构成反向转移；问题仅在非负金额的接收方上溢分支。", Preconditions: "amount>=0；senderBalance>=amount；不同账户；receiverBalance>MaxInt-amount；SDK两次读取和两次写入成功。"}
	if x := append(transferTextChecks(s, f), transferPostTextChecks(s, f)...); len(x) != 0 {
		t.Fatal(x)
	}
	unsafe := transferFixture(t, transferTestSource(false, false))
	ut := buildTransferTraces(unsafe)[0]
	f.Evidence = ut.Evidence
	if len(transferPostTextChecks(unsafe, f)) == 0 {
		t.Fatal("unproved textual denial suppressed source obligations")
	}
	if !strings.Contains(transferRiskNarrative(tr, "负金额分支被 amount<0 拒绝，不构成反向转移；但负金额仍发生反向转移"), "但负金额仍发生反向转移") {
		t.Fatal("later affirmative statement removed")
	}
}
