package audit

import (
	"strings"
	"testing"
)

func TestRejectedListScopeDoesNotInvertNumericClaims(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"被拒绝的越界输入（如 256、346、384）不能构成绕过。", true},
		{"被拒绝的输入（如 256、346）无法绕过。", true},
		{"被拒绝的越界输入（如 1、2）不能构成绕过。", false},
		{"如 256、346 可以通过。其他被拒绝的输入不能绕过。", false},
		{"被拒绝的越界输入（如 256、346）不能构成绕过，但仍可通过。", false},
		{"被拒绝的越界输入（如 346）不能构成绕过，int8(346)→91。", false},
	} {
		f.Reason = tc.text
		if got := factualChecks(s, f); (len(got) == 0) != tc.valid {
			t.Fatal(tc, got)
		}
	}
	f.Reason = "被拒绝的越界输入（如 256、346、384）不能构成绕过。"
	s.legacyLanguageValidation = true
	if !strings.Contains(strings.Join(factualChecks(s, f), ","), "NUMERIC_TRIGGER_EXAMPLE_REJECTED:") {
		t.Fatal("historical false rejection changed")
	}
	unsafe, uf, _ := numericFactFixture(t, "int8", false)
	uf.Reason = "被拒绝的越界输入（如 257、346）不能构成绕过。"
	if !strings.Contains(strings.Join(factualChecks(unsafe, uf), ","), "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:") {
		t.Fatal("real passing inputs hidden by negative prose")
	}
}

func TestReadSuccessAfterCompleteArgumentLists(t *testing.T) {
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{`后续 sdk.Instance.GetState("vault","value") 必须成功返回（err 为 nil）。`, true},
		{`GetState("very-long-namespace","very-long-field") 成功`, true},
		{`GetState(keyFor("a)"),fieldName) 成功`, true},
		{`GetState("成功","value") 返回失败`, false},
		{`GetState("value","success") 未成功`, false},
		{`GetState("value","success") 无论成功失败`, false},
		{`GetState("value",broken 成功`, false},
		{`GetState("成功") 成功`, false},
	} {
		if got := readSuccessSpecified(tc.text); got != tc.valid {
			t.Fatal(tc, got)
		}
	}
	s := decisionFixture(t, checkedReadBody, false, "")
	f := Finding{Category: "CM-G04", Evidence: buildDecisionProofs(s).constraints[0].Operation, Preconditions: `PutState 失败且 GetState("very-long-namespace","very-long-field") 成功。`}
	if len(stateSuccessFieldFailures(s, f, "")) != 0 {
		t.Fatal("valid conditional read rejected")
	}
	s.legacyLanguageValidation = true
	if len(stateSuccessFieldFailures(s, f, "")) == 0 {
		t.Fatal("legacy gate no longer reproduces rejection")
	}
}
