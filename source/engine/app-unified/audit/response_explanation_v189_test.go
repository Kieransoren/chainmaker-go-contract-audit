package audit

import (
	"strings"
	"testing"
)

func hasExplanationCheck189(failures []RepairFieldFailure, code string) bool {
	for _, failure := range failures {
		if failure.Check == code {
			return true
		}
	}
	return false
}

func TestV189ActualExplanationMustFollowItsOwnSourceOrder(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{
		`record读取history作为captured，并将其拼入持久化value（captured+"::"+raw），随后把history覆盖为raw。`,
		`先构造value:=captured+"::"+raw，再执行history=raw。`,
		`先执行persist(value)，随后history=raw。`,
		`history=raw发生在构造value之后。`,
	} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: text}
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
			t.Errorf("wrong reason accepted: %s", text)
		}
		f.Reason = "源码有包级值进入当前写入。"
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, text), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
			t.Errorf("wrong reviewer basis accepted: %s", text)
		}
	}
}

func TestV189DifferentAndRenamedSourcesDoNotShareAnOrderTemplate(t *testing.T) {
	caller := `var previous string;func record(raw string)protogo.Response{value:=previous+"|"+raw;previous=raw;return persist(value)}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: `先构造value:=previous+"|"+raw，再执行previous=raw，最后调用persist(value)。`}
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("actual older source order rejected")
	}
	f.Reason = `先执行previous=raw，随后构造value:=previous+"|"+raw。`
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("reversed older source order accepted")
	}
	renamed := strings.NewReplacer("history", "lastInput", "captured", "savedInput", "raw", "incoming", "value", "payload").Replace(responseCaller185)
	helper := strings.ReplaceAll(responseHelper185, "value", "payload")
	s = returnFixture187(t, echoDeclaration187, canonicalRouter187, renamed, helper, nil)
	flow = SourceResponsePayloadFlows(s)[0]
	f = Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: `先构造payload:=savedInput+"::"+incoming，再将incoming赋给lastInput。`}
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("renamed source lost binding")
	}
}

func TestV189CorrectOrderCriticismAndHypothesisAreNotPositiveClaims(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{
		`先读取captured:=history，然后history=raw，再构造value:=captured+"::"+raw，最后persist(value)。`,
		`不能说先构造value，再执行history=raw；实际赋值在构造之前。`,
		`“先构造value，再执行history=raw”不符合源码，实际赋值在构造之前。`,
		`若先构造value，再执行history=raw，会改变当前代码；这里没有这样改动。`,
	} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: text}
		if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
			t.Errorf("non-assertion rejected: %s", text)
		}
	}
}

func TestV189InputIndependenceDoesNotEstablishMemoryTeardown(t *testing.T) {
	// Use the genuine package-variable copy path, not the pure local copy control.
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, `var history string;func record(raw string)protogo.Response{history=raw;value:=history;return persist(value)}`, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, "包级history未在调用之间保留或影响业务数据。"), "SOURCE_GLOBAL_MEMORY_LIFETIME_UNVERIFIED") {
		t.Fatal("lifecycle inferred from input-copy proof")
	}
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, "当前输入不受旧值影响，不代表变量未在调用之间保留；实际生命周期未知。"), "SOURCE_GLOBAL_MEMORY_LIFETIME_UNVERIFIED") {
		t.Fatal("explicit lifecycle uncertainty rejected")
	}
}

func TestV189ParsedBoundSuccessExampleSatisfiesCoverageWithoutLanguageGuessing(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: "persist成功返回固定accepted。", Suggestion: "还需在persist的Success中返回当前输入（如sdk.Success([]byte(value))），保留PutState错误检查。"}
	if hasExplanationCheck189(responsePayloadFieldFailures(s, f, ""), "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED") {
		t.Fatal("actual valid parameter example still refused")
	}
	f.Suggestion = "不要改为sdk.Success([]byte(value))。"
	if !hasExplanationCheck189(responsePayloadFieldFailures(s, f, ""), "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED") {
		t.Fatal("prohibited example counted as positive coverage")
	}
}

func TestV189AckProhibitionsDoNotHideLaterPositiveOrDoubleNegativeEdits(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Suggestion = "成功返回仍为字面量accepted，不得改为回显输入；保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("genuine prohibition refused", got, err)
	}
	d.Suggestion += "随后改为回显输入。"
	if _, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("later positive change escaped")
	}
	d.Suggestion = "不是不得改为回显输入；保留PutState错误检查。"
	if _, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("double negative exempted")
	}
}

func TestV189PersistenceOnlyDoesNotInventRequiredReturnContract(t *testing.T) {
	s := returnFixture187(t, "record durably stores this transaction's value in receipts/item.", canonicalRouter187, responseCaller185, responseHelper185, nil)
	if got := SourceReturnChecks(s); len(got) != 0 {
		t.Fatal("persistence statement invented a mandatory return topic", got)
	}
	s = returnFixture187(t, "persist the supplied value unchanged. The success response is application-specific and needs separate requirements review. Propagate SDK write failures.", canonicalRouter187, directCopy187, responseHelper185, nil)
	if got := SourceReturnChecks(s); len(got) != 1 || got[0].SourceStatus != "UNKNOWN_DECLARATION" {
		t.Fatal("explicit ambiguous response requirement dropped", got)
	}
}
