package audit

import (
	"strings"
	"testing"
)

func TestV193HypotheticalPreconditionsAreNotRewrittenSource(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{
		`调用record时history已被先前调用赋过非空值（例如先前调用写入"prev"），本次输入raw为"current"；此时captured="prev"，写入与返回为"prev::current"。`,
		`假设history="prev"；此时captured="prev"，raw="current"。`,
		"`captured=\"prev\"`表示所选运行条件的局部变量值。",
	} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Preconditions: text}
		if got := sourceAssertionFailures192(s, f, ""); hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
			t.Errorf("runtime valuation confused with source syntax: %s: %v", text, got)
		}
	}
}

func TestV193ExplicitSourceContradictionsStillFailEveryField(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{
		"当前源码执行`captured:=\"history\"`。",
		"假设captured=\"prev\"。当前源码执行`captured:=\"history\"`。",
	} {
		for field := 0; field < 3; field++ {
			f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
			basis := ""
			switch field {
			case 0:
				f.Reason = text
			case 1:
				f.Preconditions = text
			case 2:
				basis = text
			}
			if got := sourceAssertionFailures192(s, f, basis); !hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
				t.Errorf("current source contradiction passed field%d: %s %v", field, text, got)
			}
		}
	}
}

func TestV193ValidatedActualHelperAckCanCoverMainAdvice(t *testing.T) {
	for _, name := range []string{"persist", "storeReceipt"} {
		helper := strings.ReplaceAll(strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), "persist", name)
		caller := strings.ReplaceAll(responseCaller185, "persist", name)
		s := returnFixture187(t, ackDeclaration187, canonicalRouter187, caller, helper, nil)
		flow := SourceResponsePayloadFlows(s)[0]
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: "当前写入使用包历史。", Suggestion: "record直接传入raw；保留已有PutState错误检查。"}
		topic := sourceReturnDecision187(SourceReturnChecks(s)[0])
		topic.Basis = "成功返回字面量accepted，符合声明。"
		topic.Suggestion = "保留" + name + "成功分支的字面量accepted及已有PutState错误检查；无需改为回显raw。"
		topics := validatedReturnTopics191(s, []SourceReturnDecision{topic})
		codes, bindings := composeResponseCoverage191(s, "one", f, []string{"RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED", "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED"}, topics)
		if len(codes) != 0 || len(bindings) != 1 || bindings[0].TopicID != topic.ID || bindings[0].ProposalSHA256 != Hash(JSON(topic)) || bindings[0].Version != "response-topic-coverage/1.1" {
			t.Errorf("actual helper ACK was refused: %s %v %v %v", name, codes, bindings, topics)
		}
	}
}

func TestV193AckCoverageNeverAuthorizesForeignNegatedOrContradictoryAdvice(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	for _, text := range []string{
		"不要保留persist成功分支的字面量accepted。",
		"无需保留persist成功分支的字面量accepted。",
		"保留not_persist成功分支的字面量accepted。",
		"保留persist成功分支的字面量rejected。",
		"保留persist成功分支的字面量accepted；但成功响应必须回显当前输入。",
	} {
		topic := sourceReturnDecision187(SourceReturnChecks(s)[0])
		topic.Basis = "成功返回accepted。"
		topic.Suggestion = text
		codes, bindings := composeResponseCoverage191(s, "one", f, []string{"RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED"}, validatedReturnTopics191(s, []SourceReturnDecision{topic}))
		if len(codes) != 1 || len(bindings) != 0 {
			t.Errorf("unsafe coverage: %s %v %v", text, codes, bindings)
		}
	}
	topic := sourceReturnDecision187(SourceReturnChecks(s)[0])
	topic.Basis = "成功返回accepted。"
	topic.Suggestion = "保留persist成功分支的字面量accepted。"
	for _, foreign := range []bool{false, true} {
		decisions := []SourceReturnDecision{topic, topic}
		if foreign {
			decisions = decisions[:1]
			decisions[0].ID = "foreign"
		}
		codes, bindings := composeResponseCoverage191(s, "one", f, []string{"RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED"}, validatedReturnTopics191(s, decisions))
		if len(codes) != 1 || len(bindings) != 0 {
			t.Fatal("foreign/duplicate topic authorized coverage", codes, bindings)
		}
	}
}

func TestV193SameRetentionPhraseMustFailAnEchoDeclaration(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	check := SourceReturnChecks(s)[0]
	flow := SourceResponsePayloadFlows(s)[0]
	if got := returnContractTextFailuresForSource188(s, *check.Contract, flow, "", "", "保留persist成功分支的字面量accepted及现有PutState错误检查。", ""); !hasExplanationCheck189(got, "SOURCE_RETURN_CONSTANT_RETENTION_CONTRADICTS_DECLARATION") {
		t.Fatal("allowed-ACK phrase bypassed actual echo declaration", got)
	}
}

func TestV193LegacyControlPreservesOriginal192Gates(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	s.legacyGatePrecision193 = true
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Preconditions: `假设history="prev"；此时captured="prev"。`}
	if got := sourceAssertionFailures192(s, f, ""); !hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
		t.Fatal("original192 condition gate changed", got)
	}
	if sourceAckRetention193(s, flow, "保留persist成功分支的字面量accepted。") {
		t.Fatal("new retention leaked into original192")
	}
}

func TestV193UnrelatedSourceSentenceDoesNotTurnConditionsIntoCode(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{`源码分析没有执行此合约；captured="prev"为本条件取值。`, `源码顺序受限。假设captured="prev"。`} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Preconditions: text}
		if got := sourceAssertionFailures192(s, f, ""); hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
			t.Fatal("source cue leaked across clause", text, got)
		}
	}
}

func TestV193ActualPathRetentionAndEachOccurrencePolarity(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{"保留 persist 成功路径的字面量 accepted 及现有 PutState 错误检查，无需改为回显本次输入。", "不要取消；保留persist成功路径的字面量accepted。", "无需删除该响应；保持persist成功时返回的字面量accepted。", "“保留persist成功路径的字面量accepted”并非建议；但保留persist成功路径的字面量accepted。"} {
		if !sourceAckRetention193(s, flow, text) {
			t.Errorf("actual positive retention rejected: %s", text)
		}
	}
	for _, text := range []string{"无需保留persist成功路径的字面量accepted。", "不要保留persist成功路径的字面量accepted。", "假设保留persist成功路径的字面量accepted。", "“保留persist成功路径的字面量accepted”并非建议。", "“保留persist成功路径的字面量accepted”不符合源码。"} {
		if sourceAckRetention193(s, flow, text) {
			t.Errorf("negative/hypothetical retention credited: %s", text)
		}
	}
}
