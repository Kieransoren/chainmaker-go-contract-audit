package audit

import (
	"strings"
	"testing"
)

func TestV192LiteralEmptyResponseHasAnEmptyInputEqualityException(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("")`, 1), nil)
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = "成功返回既非当前输入也非空输入原样回显。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("fixed empty literal incorrectly rejected empty input equality", out)
	}
}

func TestV192AssertedSourceExpressionMustNotReplaceIdentifierWithLiteral(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: `源码用 captured:="history" 拼接当前写入值。`}
	if got := reviewBoundFieldFailures(s, f, ""); !hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
		t.Fatal("wrong source literal passed", got)
	}
}

func TestV192RuntimeIrreproducibilityRequiresEvidenceBeyondSourceDependence(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: "写入值受历史影响，因此持久化结果不确定且不可复现。"}
	if got := reviewBoundFieldFailures(s, f, ""); !hasExplanationCheck189(got, "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED") {
		t.Fatal("unsupported runtime overclaim passed", got)
	}
}

func TestV192RetainedAdviceMustNotRequireAnAlreadyWithdrawnInputCopyRepair(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	caller := `var history string
func record(raw string)protogo.Response{history=raw;value:=history;return persist(value)}`
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, helper, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	g3 := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	g4 := Finding{Category: "CM-G04", Evidence: flow.Write, Reason: "PutState错误被丢弃。", Preconditions: "本次PutState返回错误。", Suggestion: "添加PutState错误检查，失败时返回cm.Error；保留value为当前输入（配合CM-G03修复后即为raw）。"}
	d3 := ReviewDecision{ID: "g3", Disposition: "withdraw", Basis: "本次先history=raw再读取为value，当前输入拷贝与旧值无关。", Claims: hostSafeWithdrawalWitness(s, g3)}
	for _, order := range factsFor(s).Orders {
		if factOverlaps(order.Evidence, g3.Evidence) {
			before := order.AssignmentBeforeCall
			d3.Claims = append(d3.Claims, EvidenceClaim{FactID: order.ID, Kind: "assignment_order", Before: &before})
		}
	}
	d4 := ReviewDecision{ID: "g4", Disposition: "accept", Basis: "PutState错误确被丢弃，添加错误检查。"}
	rows, err := applyReview(s, []CandidateRecord{{ID: "g3", Original: g3, Draft: g3}, {ID: "g4", Original: g4, Draft: g4}}, ReviewOutput{Decisions: []ReviewDecision{d3, d4}}, sdkReference(s))
	if err != nil || len(rows) != 2 || rows[0].Disposition != "withdraw" {
		t.Fatal("withdrawal fixture failed", rows, err)
	}
	if !strings.Contains(strings.Join(rows[1].Checks, ","), "ADVICE_DEPENDS_ON_WITHDRAWN_SOURCE_REPAIR") {
		t.Fatal("stale required repair dependency passed", rows[1])
	}
	plan := buildRepairFieldPlan(s, rows[1])
	if !strings.Contains(strings.Join(plan.RequiredPatchFields, ","), "suggestion") {
		t.Fatal("failed dependency has no required repair field", plan)
	}
}

func TestV192PredicateMatrixDistinguishesEqualityExceptionsAndSDKFailures(t *testing.T) {
	for _, kind := range []string{"empty", "literal", "parameter", "discarded"} {
		helper := responseHelper185
		literal := ""
		if kind == "literal" {
			literal = "receipt"
		}
		if kind != "parameter" {
			helper = strings.Replace(helper, "[]byte(value)", "[]byte("+string(JSON(literal))[:len(JSON(literal))-1]+")", 1)
		}
		if kind == "discarded" {
			helper = `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(""))}`
		}
		s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, helper, nil)
		facts := SourceResponsePredicates(s)
		if len(facts) != 1 {
			t.Fatal(kind, facts)
		}
		fact := facts[0]
		if fact.SourceDigest != s.Digest || fact.AttemptedWriteRelation != "ALL_INPUTS_EQUAL_WITHIN_SCOPE" || fact.InputParameter != "raw" || len(fact.Cases) < 4 {
			t.Fatal(kind, fact)
		}
		if kind == "parameter" {
			if fact.Kind != "ALL_SUCCESS_INPUTS_EQUAL" || fact.EqualityInput != nil || fact.HasMismatchWitness {
				t.Fatal(kind, fact)
			}
		} else if fact.Kind != "EQUAL_IFF_INPUT_EQUALS_CONSTANT" || fact.EqualityInput == nil || *fact.EqualityInput != literal || !fact.HasMismatchWitness {
			t.Fatal(kind, fact)
		}
		matching, failedSuccess := 0, 0
		for _, c := range fact.Cases {
			if c.SuccessReturned {
				if c.EqualsInput == nil || c.SuccessPayload == nil || *c.EqualsInput != (*c.SuccessPayload == c.Input) {
					t.Fatal("invalid equality case", c)
				}
				if *c.EqualsInput {
					matching++
				}
				if !c.WriteSucceeds {
					failedSuccess++
				}
			} else if c.EqualsInput != nil || c.SuccessPayload != nil {
				t.Fatal("checked error forged a success payload", c)
			}
		}
		if matching < 1 || (kind == "discarded" && failedSuccess == 0) || (kind != "discarded" && failedSuccess != 0) {
			t.Fatal(kind, matching, failedSuccess)
		}
		view := responsePredicateInput192(facts)
		if len(view) != 1 || len(view[0]["case_columns"].([]string)) != 8 {
			t.Fatal("unbound compact case columns", view)
		}
		for _, e := range fact.Evidence {
			if ValidateEvidence(s, e) != nil {
				t.Fatal("unbound predicate evidence", e)
			}
		}
	}
}

func TestV192EqualityNegationHypothesisAndLaterAssertions(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, good := range []string{"空输入时返回空串相等，非空输入不回显；仍不满足所有输入原样返回的函数要求。", "不能说空输入也不回显；实际空输入相等。", "假设空输入也不回显，则还需另行论证。", "“空输入也不回显”不符合源码。", "非空输入也不回显。"} {
		if got := predicateTextFailures192(s, flow, good, "", "", ""); len(got) > 0 {
			t.Errorf("qualified/negative text refused: %s %v", good, got)
		}
	}
	for _, bad := range []string{"空输入也不回显。", "对所有输入都不回显。", "不是不能说空输入也不回显。", "不能说空输入也不回显；但空输入也不回显。"} {
		if got := predicateTextFailures192(s, flow, bad, "", "", ""); !hasExplanationCheck189(got, "SOURCE_INPUT_EQUALITY_EXCEPTION_CONTRADICTED") {
			t.Errorf("false equality assertion escaped: %s %v", bad, got)
		}
	}
}

func TestV192CurrentSourceExpressionComparisonCoversStringConstruction(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{`源码构造value:=captured+"wrong"+raw。`, `源码读取captured:="history"。`} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: text}
		if got := sourceAssertionFailures192(s, f, ""); !hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
			t.Errorf("wrong parsed expression escaped: %s %v", text, got)
		}
	}
	for _, text := range []string{`源码构造value:=(captured+"::")+raw。`, `先history=raw再读取为value。`, `建议改为captured:="history"。`, `不能说captured:="history"；实际captured:=history。`, `“captured:="history"”不符合源码。`} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: text}
		if got := sourceAssertionFailures192(s, f, ""); hasExplanationCheck189(got, "SOURCE_ASSIGNMENT_EXPRESSION_MISMATCH") {
			t.Errorf("equivalent/negative/future expression refused: %s %v", text, got)
		}
	}
}

func TestV192RuntimeClaimsKeepNegativeOccurrencesAndSourceScope(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, text := range []string{"不能说持久化结果不确定，固定输入和前值时可计算；部署未验证。", "“持久化结果不可复现”缺乏证据。", "源码值依赖前次输入；运行时并发影响未验证。"} {
		f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: text}
		if got := sourceAssertionFailures192(s, f, ""); hasExplanationCheck189(got, "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED") {
			t.Errorf("qualified source claim refused: %s %v", text, got)
		}
	}
}

func TestV192Private191ReplayKeepsContextAndChecks(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("")`, 1), nil)
	s.legacyResponsePredicate192 = true
	if len(SourceResponsePredicates(s)) != 0 || responsePredicatePrompt192(s, "base") != "base" {
		t.Fatal("private191 context changed")
	}
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = "空输入也不回显。"
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err != nil {
		t.Fatal("private191 wording changed", out, err)
	}
}

func TestV192AdviceDependencyPolarityAndOptionalRefactorAreSeparate(t *testing.T) {
	for _, good := range []string{"无需配合CM-G03修复后即为raw。", "可选地配合CM-G03修复后即为raw。", "作为独立重构配合CM-G03修复后即为raw。", "不能说配合CM-G03修复后即为raw；原值已经等于raw。"} {
		if positiveWithdrawnRepair192(good) {
			t.Errorf("not a required dependency: %s", good)
		}
	}
	for _, bad := range []string{"配合CM-G03修复后即为raw。", "不是无需配合CM-G03修复后即为raw。", "无需配合CM-G03修复后即为raw；但配合CM-G03修复后即为raw。"} {
		if !positiveWithdrawnRepair192(bad) {
			t.Errorf("positive dependency lost: %s", bad)
		}
	}
}
