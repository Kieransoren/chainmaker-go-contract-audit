package audit

import (
	"strings"
	"testing"
)

func TestTransferTextCannotGeneralizeOneValidExample(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence, Reason: "负金额使发送方余额增加、收款方减少，方向反转", Preconditions: "senderBalance>=amount，不同账户，两次读取和写入成功"}
	checks := strings.Join(transferPostTextChecks(s, f), "|")
	if !strings.Contains(checks, "TRANSFER_REVERSE_MOVEMENT_PRECONDITIONS_UNSPECIFIED") {
		t.Fatal(checks)
	}
	// An actual counterexample to an unconditional sender-increases claim.
	r := trace.kernel.evaluate(64, "9223372036854775807", "40", "-10", false)
	if !r.Allows || !r.Wrap || r.FromAfter != "-9223372036854775799" {
		t.Fatalf("counterexample lost: %+v", r)
	}
	f.Preconditions += "，两个余额运算不发生有符号溢出"
	if checks := transferPostTextChecks(s, f); len(checks) != 0 {
		t.Fatal(checks)
	}
}

func TestTransferTextRejectsImpossibleSubtractionAndUnsafeAdvice(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence, Reason: "原生加法可能回绕", Preconditions: "amount>=0，senderBalance>=amount，或 senderBalance-amount 下溢", Suggestion: "用 math.MaxInt-receiverBalance 判断金额边界"}
	checks := strings.Join(transferPostTextChecks(s, f), "|")
	for _, want := range []string{"TRANSFER_SENDER_UNDERFLOW_CONTRADICTS_GUARDS", "TRANSFER_ADVICE_BOUND_SUBTRACTION_MAY_WRAP"} {
		if !strings.Contains(checks, want) {
			t.Fatal(checks)
		}
	}
	f.Preconditions = "amount>=0，senderBalance>=amount"
	f.Suggestion = "在 amount>=0 检查之后判断 receiverBalance>math.MaxInt-amount，并保留读写错误传播"
	if checks := transferPostTextChecks(s, f); len(checks) != 0 {
		t.Fatal(checks)
	}
}
