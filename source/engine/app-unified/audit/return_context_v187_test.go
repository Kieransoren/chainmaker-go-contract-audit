package audit

import (
	"strings"
	"testing"
)

func TestV187CompactContextKeepsSourceDeclarationIDsAndReconstructibleEvidence(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	checks := SourceReturnChecks(s)
	v := responsePayloadInput187(flows)
	io := sourceReturnInput187(checks)
	if len(v) != 1 || len(io) != 1 || v[0]["fact_id"] != flows[0].ID || io[0]["payload_fact_id"] != flows[0].ID {
		t.Fatal(v, io)
	}
	if _, ok := v[0]["scope"]; ok {
		t.Fatal("duplicated per-fact scope")
	}
	if _, ok := v[0]["review_obligation"]; ok {
		t.Fatal("duplicated per-fact obligation")
	}
	for key, e := range map[string]Evidence{"caller_definition": flows[0].CallerDefinition, "caller_argument": flows[0].CallerArgument, "caller_return_call": flows[0].Call, "attempted_sdk_write": flows[0].Write, "success_return": flows[0].SuccessReturn} {
		ref := v[0][key].(map[string]interface{})
		if _, ok := ref["quote"]; ok {
			t.Fatal("quote not projected", key)
		}
		if ref["file"] != e.File || ref["start_byte"] != e.Start || ref["end_byte"] != e.End || ValidateEvidence(s, e) != nil {
			t.Fatal("reference cannot reconstruct the full report quote", ref, e)
		}
	}
	spec := io[0]["source_stated_contract"].(map[string]interface{})
	if spec["declaration_id"] != checks[0].Contract.ID || spec["return_mode"] != "CURRENT_INPUT" || spec["authority"] != "SOURCE_COMMENT_ONLY_UNCONFIRMED" || spec["declaration"].(map[string]interface{})["quote"] != checks[0].Contract.Declaration.Quote {
		t.Fatal("actual requirement lost", spec)
	}
	if len(JSON(v)) >= len(JSON(flows)) {
		t.Fatal("no context reduction")
	}
	if !strings.Contains(responsePayloadPrompt(s, "base"), "UNCONFIRMED") {
		t.Fatal("shared scope not supplied once")
	}
	s.legacyReturnContracts = true
	if responsePayloadPrompt(s, "base") != "base"+responsePayloadContract || len(SourceReturnChecks(s)) != 0 {
		t.Fatal("legacy context changed")
	}
}

func TestV187CorrectStillReturnsLiteralAckIsNotAFieldOmission(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal(flows)
	}
	f := Finding{Category: "CM-G03", Evidence: flows[0].CallerDefinition, Reason: "persist成功固定返回accepted，与源码明确允许的确认值相符；写入值受历史影响。", Suggestion: "删除历史令value:=raw，保留PutState错误检查，成功时仍返回字面量accepted，不要改为回显输入。"}
	if failures := responsePayloadFieldFailures(s, f, ""); len(failures) != 0 {
		t.Fatal("allowed ack wording falsely rejected", failures)
	}
	if failures := sourceReturnFieldFailures(s, f, ""); len(failures) != 0 {
		t.Fatal("allowed source declaration contradicted", failures)
	}
}

func TestV187ExplicitNegativeSDKModelReferenceMustNotBecomeAGuarantee(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	f := Finding{Category: "CM-G03", Evidence: SourceStringSequences(s)[0].Evidence}
	for _, text := range []string{
		"并发导致旧值的假设缺乏源码与SDK单线程/事务模型支持，不能据此认定缺陷。",
		"不能断言SDK单线程，实际并发模型未验证。",
	} {
		f.Reason = text
		if got := reviewBoundFieldFailures(s, f, ""); len(got) != 0 {
			t.Fatal("negative reference misread as guarantee", text, got)
		}
	}
	for _, text := range []string{
		"SDK单线程，所以不会发生并发。",
		"不是未验证SDK单线程，已经保证串行。",
		"缺乏源码与SDK单线程/事务模型支持，但SDK保证串行。",
	} {
		f.Reason = text
		if got := reviewBoundFieldFailures(s, f, ""); len(got) == 0 {
			t.Fatal("positive or double-negative false guarantee escaped", text)
		}
	}
}
