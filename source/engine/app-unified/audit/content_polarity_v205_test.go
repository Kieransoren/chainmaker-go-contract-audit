package audit

import (
	"strings"
	"testing"
)

func TestV205RejectedListAfterParenthesisIsNotABypass(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	s.contentPolarity205 = true
	f.Preconditions = "窄化后落在 [1,120] 之外的值（如 -1、0、121、256、384）会被范围检查拒绝，不构成绕过。"
	if got := factualChecks(s, f); len(got) != 0 {
		t.Fatalf("source-correct negative list rejected: %v", got)
	}
}

func TestV205NewOrderMentionsKeepLocalNegationAndActualArguments(t *testing.T) {
	caller := `var retained string;func record(incoming string)protogo.Response{payload:=retained+"|"+incoming;retained=incoming;return persist(payload)}`
	helper := strings.ReplaceAll(responseHelper185, "value", "payload")
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, helper, nil)
	s.contentPolarity205 = true
	trace := SourceResponseEvents(s)[0]
	var write ResponseEvent189
	for _, e := range trace.Events {
		if e.Kind == "SDK_WRITE_ATTEMPT" {
			write = e
		}
	}
	pattern := sourceSDKCallPattern205(write)
	if pattern == "" {
		t.Fatal("source write was not parsed")
	}
	bad := `执行` + write.Evidence.Quote + `，随后将incoming写回retained。`
	if !eventOrderContradicted205(trace, bad) {
		t.Fatal("renamed source order not bound")
	}
	for _, text := range []string{"不能说" + bad, "若" + bad, "“" + bad + "”不符合源码。"} {
		if eventOrderContradicted205(trace, text) {
			t.Errorf("criticism/hypothesis treated as positive order: %s", text)
		}
	}
	for _, text := range []string{"不是不能说" + bad, "不能说" + bad + "；实际" + bad} {
		if !eventOrderContradicted205(trace, text) {
			t.Errorf("negation hid a positive order: %s", text)
		}
	}
	if got := sourceSDKCallPattern205(ResponseEvent189{Target: "PutState", Evidence: Evidence{Quote: `different(value)`}}); got != "" {
		t.Fatal("unbound method accepted")
	}
	// This check only adds full, exact argument matches to the old grammar.
	unqualified := strings.TrimPrefix(write.Evidence.Quote, "cm.Instance.")
	if unqualified == write.Evidence.Quote {
		unqualified = strings.TrimPrefix(write.Evidence.Quote, "sdk.Instance.")
	}
	if !eventOrderContradicted205(trace, unqualified+`，随后将incoming写回retained。`) {
		t.Fatal("unqualified actual SDK call not recognized")
	}
}

func TestV205LegacyAndNewTextPoliciesDoNotShareMutableCaches(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	f.Preconditions = "越界输入（如 -1、0、256）会被范围检查拒绝，不构成绕过。"
	if len(factualChecks(s, f)) == 0 {
		t.Fatal("old fixture lost original rejection")
	}
	s.contentPolarity205 = true
	if got := factualChecks(s, f); len(got) > 0 {
		t.Fatal("new occurrence-local gate failed", got)
	}
	s.contentPolarity205 = false
	if len(factualChecks(s, f)) == 0 {
		t.Fatal("new policy contaminated old evaluation")
	}
}

func TestV205RejectedListCannotHidePassingOrLaterPositiveClaims(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	s.contentPolarity205 = true
	for _, text := range []string{
		"如 257、346）会被范围检查拒绝，不构成绕过。",
		"如 -1、0、256）会被范围检查拒绝，不构成绕过，但仍可通过。",
		"如 -1、0、256）不会被范围检查拒绝，不构成绕过。",
		"如 -1、0、256）并非会被范围检查拒绝，不构成绕过。",
		"不能声称输入（如 -1、0、256）会被范围检查拒绝，不构成绕过。",
	} {
		f.Preconditions = text
		if got := factualChecks(s, f); len(got) == 0 {
			t.Errorf("unsupported claim accepted: %s", text)
		}
	}
}

func TestV205NarrativeWriteThenAssignBindsActualSourceEvents(t *testing.T) {
	caller := `var previousReceipt string;func record(raw string)protogo.Response{value:=previousReceipt+"|"+raw;previousReceipt=raw;return persist(value)}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, responseHelper185, nil)
	s.contentPolarity205 = true
	flow := SourceResponsePayloadFlows(s)[0]
	bad := `record读取previousReceipt拼接进value并写入账本（persist中PutState("vault","item",value)），随后又把raw赋回previousReceipt。`
	// Bind the actual helper's two literal arguments; never assume another key.
	for _, trace := range SourceResponseEvents(s) {
		for _, event := range trace.Events {
			if event.Kind == "SDK_WRITE_ATTEMPT" {
				bad = `record读取previousReceipt拼接进value并写入账本（persist中` + event.Evidence.Quote + `），随后又把raw赋回previousReceipt。`
			}
		}
	}
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: bad}
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, "赋值在写入之前。"), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("wrong delivered reason was approved by a correct basis")
	}
	f.Reason = "包级历史进入当前写入。"
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, bad), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("wrong basis passed")
	}
	f.Reason = `先把raw赋回previousReceipt，随后调用persist(value)。`
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("actual assignment-before-write order rejected")
	}
}
