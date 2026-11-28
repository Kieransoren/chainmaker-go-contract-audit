package audit

import (
	"strings"
	"testing"
)

func TestV190StandaloneReturnBasisMustRespectActualSourceOrder(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = `先构造value:=captured+"::"+raw，再执行history=raw，最后调用persist(value)。`
	d.Suggestion = "将record直接return persist(raw)，保留persist已有PutState错误检查。"
	out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d})
	if err == nil || !strings.Contains(strings.Join(out[0].Checks, ","), "SOURCE_STATEMENT_ORDER_CONTRADICTED") {
		t.Fatal("standalone return topic bypassed source order", out, err)
	}
	if out[0].SourceStatus != checks[0].SourceStatus {
		t.Fatal("bad explanation rewrote source relation", out)
	}
	d.Basis = `先执行history=raw，再构造value:=captured+"::"+raw；捕获旧history在赋值之前。`
	if out, err = applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("correct order blocked", out, err)
	}
}

func TestV190StandaloneReturnTopicCannotInventExistingWriteErrorChecks(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = "当前返回值等于当前输入；persist中已检查PutState错误并在失败时返回sdk.Error。"
	d.Suggestion = "保持当前输入的成功载荷，保留persist已有的PutState错误检查。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("nonexistent error checks passed in return topic", out)
	}
	d.Basis = "在假定写入成功时，返回载荷等于当前输入；实际PutState错误被丢弃，应单独修复。"
	d.Suggestion = "保持成功载荷，添加PutState错误检查，错误时返回sdk.Error而不是Success。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("adding missing check misread as preserving one", out, err)
	}
}

func TestV190AckUnnecessaryEditIsNotPositiveProposal(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	for _, word := range []string{"无需", "不必"} {
		d.Suggestion = "保持现有成功返回字面量accepted与PutState错误检查，" + word + "改为回显输入。"
		if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
			t.Errorf("%s prohibition rejected: %v %v", word, out, err)
		}
		d.Suggestion += "随后改为回显输入。"
		if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
			t.Errorf("later positive hidden: %s %v", word, out)
		}
		d.Suggestion = "不是" + word + "改为回显输入；保留PutState错误检查。"
		if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
			t.Errorf("double negative hidden: %s %v", word, out)
		}
	}
}

func TestV190ActualPositivePayloadDirectionMustNotRejectCorrectOrderPatch(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: "persist成功时返回常量accepted。", Suggestion: "将record改为仅使用本次输入value:=raw。同时persist成功时应返回本次输入而非常量accepted（需将当前输入传入helper并以其作为Success载荷），保留persist中现有的PutState错误检查与失败返回。"}
	if failures := responsePayloadFieldFailures(s, f, ""); hasExplanationCheck189(failures, "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED") {
		t.Fatal("correct positive payload direction refused", failures)
	}
	f.Suggestion = "不要认为persist成功时应返回本次输入而非常量accepted。"
	if failures := responsePayloadFieldFailures(s, f, ""); !hasExplanationCheck189(failures, "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED") {
		t.Fatal("negative assertion supplied positive coverage", failures)
	}
}

func TestV190DiscardedErrorHasNoLaterJudgmentEvent(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G04", Evidence: flow.Write, Reason: "persist丢弃PutState错误，成功响应先于对写入结果的判断。"}
	if got := reviewBoundFieldFailures(s, f, ""); !hasExplanationCheck189(got, "RESPONSE_ERROR_JUDGMENT_EVENT_NOT_PRESENT") {
		t.Fatal("nonexistent judgment event passed", got)
	}
	f.Reason = "不能说成功响应先于对写入结果的判断；源码完全没有检查该错误。"
	if got := reviewBoundFieldFailures(s, f, ""); hasExplanationCheck189(got, "RESPONSE_ERROR_JUDGMENT_EVENT_NOT_PRESENT") {
		t.Fatal("correct criticism blocked", got)
	}
}

func TestV190ZeroBaseFindingsDoNotBypassReturnExplanationChecks(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	if findings := Scan(s).Findings; len(findings) != 0 {
		t.Fatal("not a zero-base fixture", findings)
	}
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = "先调用persist(value)，随后构造value:=raw；返回accepted。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("zero base findings bypassed return order gate", out)
	}
	d.Basis = "先构造value:=raw，再调用persist(value)；成功返回accepted，与原样回显输入声明不符。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("supported pure return explanation rejected", out, err)
	}
}

func TestV190PrivateReplayRetains189PromptAndChecks(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
	s.legacyReturnTopic190 = true
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = "persist中已检查PutState错误，返回值等于当前输入。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("historical189 text behavior rewritten", out, err)
	}
	prompt := sourceReturnReviewPrompt(s, "base")
	if strings.Contains(prompt, "RESPONSE TEXT QUALITY") || !strings.Contains(prompt, "SOURCE EVENT ORDER") || len(SourceResponseEvents(s)) == 0 {
		t.Fatal("private replay erased189 capabilities", prompt)
	}
}

func TestV190ErrorPresencePolarityAndRenamedHelpers(t *testing.T) {
	helper := `func storeValue(item string)protogo.Response{_ = cm.Instance.PutState("receipts","item",item);return cm.Success([]byte(item))}`
	caller := strings.ReplaceAll(directCopy187, "persist(", "storeValue(")
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, helper, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, good := range []string{"添加PutState错误检查并在失败时返回错误。", "不能说storeValue中已检查PutState错误；实际丢弃错误。", "“storeValue中已检查错误”不符合源码。"} {
		if got := discardedErrorTextFailures190(flow, good, "", "", ""); len(got) > 0 {
			t.Errorf("good text refused: %s %v", good, got)
		}
	}
	for _, bad := range []string{"storeValue中已检查PutState错误。", "保留对PutState错误的检查与传播。", "不能说storeValue中已检查PutState错误；但是storeValue中已检查错误。", "不是不能说storeValue中已检查PutState错误。"} {
		if got := discardedErrorTextFailures190(flow, bad, "", "", ""); !hasExplanationCheck189(got, "RESPONSE_DISCARDED_ERROR_CHECK_NOT_PRESENT") {
			t.Errorf("bad text accepted: %s %v", bad, got)
		}
	}
	checked := ResponsePayloadFlowFact{SDKErrorMode: "CHECKED_REJECT", Helper: "storeValue"}
	if got := discardedErrorTextFailures190(checked, "storeValue中已检查PutState错误。", "", "", ""); len(got) > 0 {
		t.Fatal("genuine checked errors denied", got)
	}
}
