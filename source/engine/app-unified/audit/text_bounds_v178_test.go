package audit

import (
	"strings"
	"testing"
)

func TestV178NumericTypeWidthIsNotTheExampleInput(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{"例如346（int8 回绕为 90）、257（回绕为1），通过范围检查。", false},
		{"例如346（int8 回绕为 89），通过范围检查。", true},
		{"例如8→90，绕过范围检查。", true},
		{"例如int8(385)→129，绕过范围检查。", true},
	} {
		f.Reason = tc.text
		if got := factualChecks(s, f); (len(got) > 0) != tc.bad {
			t.Fatal(tc, got)
		}
	}
}

func TestV178ExplicitPreviousInputConditionIsRecognized(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: `空前值时结果为":"+raw。`, Preconditions: `先执行过一次submit且该次raw为非空字符串，随后再次调用，此时prior非空。`}
	if got := emptyValueFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal(got)
	}
	f.Preconditions = strings.Replace(f.Preconditions, "且该次raw为非空字符串", "", 1)
	if got := emptyValueFieldFailures(s, f, ""); len(got) == 0 {
		t.Fatal("unproved nonempty history accepted")
	}
}

func TestV178EmptyCaseUsesOnlyBoundEscapedExpression(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: `历史值参与写入。`, Preconditions: `cache初始为空字符串时，结果为\":\"+raw。`}
	if got := emptyValueFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal(got)
	}
	f.Preconditions = `cache初始为空字符串时，结果为prior+\":\"+raw。`
	if got := emptyValueFieldFailures(s, f, ""); len(got) == 0 {
		t.Fatal("escaped longer expression accepted")
	}
}

func TestV178ImmediateConditionalReadReference(t *testing.T) {
	s := decisionFixture(t, checkedReadBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	f := Finding{Category: "CM-G04", Evidence: c.Operation, Preconditions: "写入失败，随后GetState成功。", Reason: "随后执行GetState；若该读取成功（err==nil），则无论先前写入是否成功都会返回sdk.Success。"}
	if got := stateSuccessFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal(got)
	}
	f.Reason = "随后执行GetState；无论该读取是否成功，都会直接返回sdk.Success。"
	if got := stateSuccessFieldFailures(s, f, ""); len(got) == 0 {
		t.Fatal("unconditional read failure accepted")
	}
}

func TestV178EarlierCallCannotMakeInputAssignedGlobalNonempty(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: `空前值时结果为":"+raw。`, Preconditions: "先执行过一次record（使cache非空），随后再次调用。"}
	if got := emptyValueFieldFailures(s, f, ""); len(got) == 0 {
		t.Fatal("empty earlier input ignored")
	}
	f.Preconditions = "先执行过一次record且该次raw为非空字符串（使cache非空），随后再次调用。"
	if got := emptyValueFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal(got)
	}
}
