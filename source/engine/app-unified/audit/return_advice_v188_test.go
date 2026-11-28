package audit

import (
	"strings"
	"testing"
)

func TestV188ActualHelperAdviceCannotUseCallerOnlyIdentifier(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	for _, bad := range []string{
		"将成功返回载荷改为回显当前输入（如 sdk.Success([]byte(raw))），保留PutState错误检查。",
		"将persist成功分支改为sdk.Success([]byte(history))，保留PutState错误检查。",
	} {
		d := sourceReturnDecision187(checks[0])
		d.Suggestion = bad
		got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d})
		if err == nil || got[0].Status != "UNRESOLVED" {
			t.Errorf("unbound helper code example accepted: %s", bad)
		}
		flow := SourceResponsePayloadFlows(s)[0]
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Suggestion: bad}
		if len(sourceReturnFieldFailures(s, f, "")) == 0 {
			t.Errorf("candidate advice lacks helper binding check: %s", bad)
		}
	}
	good := sourceReturnDecision187(checks[0])
	good.Suggestion = "先在record令value:=raw，再将persist成功返回改为sdk.Success([]byte(value))，保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{good}); err != nil {
		t.Fatal(got, err)
	}
}

func TestV188HelperParameterBindingFollowsSourceNames(t *testing.T) {
	helper := strings.ReplaceAll(strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), "value", "payload")
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
	checks := SourceReturnChecks(s)
	if len(checks) != 1 {
		t.Fatal(checks)
	}
	for name, wantBad := range map[string]bool{"payload": false, "value": true, "raw": true} {
		d := sourceReturnDecision187(checks[0])
		d.Suggestion = "将persist成功返回改为sdk.Success([]byte(" + name + "))，保留PutState错误检查。"
		_, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d})
		if (err != nil) != wantBad {
			t.Errorf("identifier %s: %v", name, err)
		}
	}
}

func TestV188ReproducedAckVariantAndEchoContradiction(t *testing.T) {
	helper := strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1)
	ack := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, helper, nil)
	flow := SourceResponsePayloadFlows(ack)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	text := "移除历史拼接并保留PutState错误检查。成功返回仍为字面量 accepted，无需改动。"
	if !allowedAckAdvice187(ack, f, text) {
		t.Error("actual legitimate187 wording still rejected")
	}
	if allowedAckAdvice187(ack, f, strings.Replace(text, "accepted", "different", 1)) {
		t.Error("wrong literal accepted")
	}
	echo := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, helper, nil)
	f.Suggestion = text
	if len(sourceReturnFieldFailures(echo, f, "")) == 0 {
		t.Error("new retention wording hides echo contradiction")
	}
}

func TestV188NegativeCodeExampleDoesNotBecomeProposedEdit(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Suggestion = "不要改为sdk.Success([]byte(raw))，应使用sdk.Success([]byte(value))，保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("negative example refused", got, err)
	}
	d.Suggestion += "另外改为sdk.Success([]byte(raw))。"
	if _, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Error("later positive unbound example escaped")
	}
}

func TestV188Legacy187KeepsOriginalAdviceAndPromptBehavior(t *testing.T) {
	helper := strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1)
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
	s.legacyReturnAdvice188 = true
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Suggestion = "在persist成功分支改为sdk.Success([]byte(raw))，保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("legacy187 gate changed", got, err)
	}
	if strings.Contains(responsePayloadPrompt(s, "base"), "HELPER EDIT SCOPE") || strings.Contains(sourceReturnReviewPrompt(s, "base"), "HELPER EDIT SCOPE") {
		t.Fatal("legacy187 prompt changed")
	}
	s = returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, helper, nil)
	s.legacyReturnAdvice188 = true
	flow := SourceResponsePayloadFlows(s)[0]
	if allowedAckAdvice187(s, Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}, "成功返回仍为字面量accepted，无需改动。") {
		t.Fatal("legacy187 wording changed")
	}
}

func TestV188AttributedBadExampleAndDoubleNegationAreOccurrenceLocal(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Suggestion = "原建议“sdk.Success([]byte(raw))”不符合源码，应在persist使用sdk.Success([]byte(value))并保留PutState错误检查。"
	if got, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal(got, err)
	}
	d.Suggestion += "随后改为sdk.Success([]byte(raw))。"
	if _, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Error("a second positive occurrence escaped")
	}
	d.Suggestion = "不是不能使用sdk.Success([]byte(raw))，保留PutState错误检查。"
	if _, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Error("double negation became a prohibition exemption")
	}
}
