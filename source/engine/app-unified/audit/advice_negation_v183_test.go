package audit

import (
	"strings"
	"testing"
)

func TestV183TransferAdviceExcludesOnlyLocalNegatedExpression(t *testing.T) {
	for _, text := range []string{
		"注意是 MaxInt-amount，不是 MaxInt-receiverBalance）",
		"先验证 amount>=0，再检查 receiverBalance>math.MaxInt-amount；并非 `math.MaxInt-receiverBalance`",
		"不要使用 math.MaxInt-receiverBalance",
	} {
		if proposedUnsafeTransferBound(text, "receiverBalance") {
			t.Errorf("explicit local exclusion rejected: %s", text)
		}
	}
	for _, text := range []string{
		"使用 math.MaxInt-receiverBalance",
		"不是 MaxInt-receiverBalance；然后计算 math.MaxInt-receiverBalance",
		"不是 MaxInt-receiverBalance，但可使用 MaxInt-receiverBalance",
		"不是 MaxInt-receiverBalance，应当使用 MaxInt-receiverBalance",
		"不是 MaxInt-receiverBalance，而是仍要使用 MaxInt-receiverBalance",
		"并非不要使用 math.MaxInt-receiverBalance",
		"不是不能使用 math.MaxInt-receiverBalance",
		"旧建议说不是 MaxInt-receiverBalance",
		"不是 MaxInt-receiverBalance 才是错误的说法",
		"不是 MaxInt-receiverBalance，而是 MaxInt-receiverBalance",
	} {
		if !proposedUnsafeTransferBound(text, "receiverBalance") {
			t.Errorf("positive/ambiguous occurrence hidden: %s", text)
		}
	}
}

func TestV183RecordedTransferAdviceKeepsOtherChecks(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence, Reason: "原生接收方加法可能回绕", Preconditions: "amount>=0；senderBalance>=amount；两次读取和两次写入成功；不同账户", Suggestion: "在 amount<0 拒绝之后、执行 senderBalance-=amount 与 receiverBalance+=amount 之前，增加检查：若 receiverBalance > math.MaxInt-amount 则返回 sdk.Error 拒绝交易（注意是 MaxInt-amount，不是 MaxInt-receiverBalance）。保留 amount>=0 与零值允许、senderBalance>=amount 资金检查、键名与写入顺序，以及现有所有 SDK 读写错误传播和成功返回语义。"}
	if checks := transferPostTextChecks(s, f); len(checks) != 0 {
		t.Fatal(checks)
	}
	s.legacyAdviceNegation = true
	if !strings.Contains(strings.Join(transferPostTextChecks(s, f), "|"), "TRANSFER_ADVICE_BOUND_SUBTRACTION_MAY_WRAP") {
		t.Fatal("original failure not preserved")
	}
	s.legacyAdviceNegation = false
	f.Suggestion += "另可使用 math.MaxInt-receiverBalance。"
	if !strings.Contains(strings.Join(transferPostTextChecks(s, f), "|"), "TRANSFER_ADVICE_BOUND_SUBTRACTION_MAY_WRAP") {
		t.Fatal("unsafe later advice accepted")
	}
}
