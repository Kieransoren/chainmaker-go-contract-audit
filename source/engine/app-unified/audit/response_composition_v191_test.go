package audit

import (
	"strings"
	"testing"
)

func TestV191CallerAndHelperExamplesUseTheirActualScope(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	contract := *SourceReturnChecks(s)[0].Contract
	good := "在record中于persist成功后返回cm.Success([]byte(raw))；必须先检查persist的Response是否失败并原样传播错误，具体补丁尚未编译。"
	if got := returnContractTextFailuresForSource188(s, contract, flow, "", "", good, ""); hasExplanationCheck189(got, "SOURCE_RETURN_SUCCESS_EXAMPLE_PARAMETER_NOT_BOUND") {
		t.Fatal("caller parameter incorrectly forced into helper scope", got)
	}
	for _, bad := range []string{
		"在persist中将成功响应替换为cm.Success([]byte(raw))。",
		"在record中成功时返回cm.Success([]byte(missing))。",
		"在record中成功时返回cm.Success([]byte(neverDefined))。",
		"在record中成功时返回cm.Success([]byte(raw))。随后在persist中改为cm.Success([]byte(raw))。",
	} {
		if got := returnContractTextFailuresForSource188(s, contract, flow, "", "", bad, ""); !hasExplanationCheck189(got, "SOURCE_RETURN_SUCCESS_EXAMPLE_PARAMETER_NOT_BOUND") {
			t.Errorf("unbound or wrong-scope example accepted: %s %v", bad, got)
		}
	}
}

func TestV191LiteralResponseIdentityCheckedInWithdrawalsAndReturnTopics(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	bad := "写入/返回正是本次raw，因此包历史不再影响写入。"
	if got := sourceReturnFieldFailures(s, f, bad); !hasExplanationCheck189(got, "SOURCE_LITERAL_RESPONSE_NOT_CURRENT_INPUT") {
		t.Fatal("false response identity in withdrawal passed", got)
	}
	checks := SourceReturnChecks(s)
	d := sourceReturnDecision187(checks[0])
	d.Basis = bad
	if out, err := applySourceReturnReview(s, checks, []SourceReturnDecision{d}); err == nil {
		t.Fatal("false response identity in topic passed", out)
	}
}

func TestV191OwnedPromptGuidesAreIdempotent(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	prompt := sourceReturnReviewPrompt(s, sourceFocusedReviewPrompt(s, nil, "base"))
	for _, guide := range []string{responseEventGuide189, sourceReturnAdviceContract188, returnTopicQualityGuide190} {
		if count := strings.Count(prompt, guide); count != 1 {
			t.Errorf("owned guide occurrences = %d", count)
		}
	}
	if !strings.Contains(prompt, sourceReturnReviewContract) || !strings.Contains(prompt, compactResponsePayloadContract187) {
		t.Fatal("dedup lost required review schema/source obligations", prompt)
	}
}

func TestV191ReturnCoverageComposesWithoutRewritingModelText(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: "当前写入受包历史影响。", Suggestion: "将record直接改为return persist(raw)，保留persist已有PutState错误检查。"}
	record := CandidateRecord{ID: "candidate-0001", Draft: f, Original: f}
	d := ReviewDecision{ID: record.ID, Disposition: "accept", Basis: "调用方修复写入。"}
	topic := sourceReturnDecision187(SourceReturnChecks(s)[0])
	topic.Basis = "成功返回accepted，符合源码声明的固定确认值。"
	topic.Suggestion = "保持成功返回accepted和原有PutState错误检查。"
	out, err := applyReview(s, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{d}, SourceReturnDecisions: []SourceReturnDecision{topic}}, sdkReference(s))
	if err != nil || len(out) != 1 {
		t.Fatal(out, err)
	}
	for _, code := range []string{"RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED", "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED"} {
		if strings.Contains(strings.Join(out[0].Checks, ","), code) {
			t.Errorf("validated same-flow topic did not cover %s: %v", code, out[0].Checks)
		}
	}
	if !strings.Contains(string(JSON(out[0])), "response_coverage_bindings") || out[0].Draft.Reason != f.Reason || out[0].Proposal.Basis != d.Basis {
		t.Fatal("coverage provenance missing or model text rewritten", out)
	}
}

func TestV191ScopeBindingsTrackRenamesAndEachOccurrence(t *testing.T) {
	caller := strings.NewReplacer("record", "submitEntry", "raw", "incoming", "value", "payload", "persist", "storeValue").Replace(responseCaller185)
	helper := strings.NewReplacer("persist", "storeValue", "value", "item").Replace(responseHelper185)
	router := strings.ReplaceAll(canonicalRouter187, "record", "submitEntry")
	s := returnFixture187(t, echoDeclaration187, router, caller, helper, nil)
	flow := SourceResponsePayloadFlows(s)[0]
	good := "在`submitEntry`中于storeValue成功后返回cm.Success([]byte(incoming))；在storeValue中改为cm.Success([]byte(item))。"
	witnesses := responseEditScopeBindings191(s, flow, good)
	if len(witnesses) != 2 || !witnesses[0].Bound || !witnesses[1].Bound || witnesses[0].Kind != "EXPLICIT_CALLER_PARAMETER_OR_LOCAL" || witnesses[1].Kind != "EXISTING_HELPER_PARAMETER" || witnesses[0].ModelTextSHA256 != Hash([]byte(good)) || ValidateEvidence(s, witnesses[0].Evidence) != nil {
		t.Fatal("actual renamed scope/provenance not bound", witnesses)
	}
	for _, bad := range []string{"在storeValue中改为cm.Success([]byte(incoming))。", "在not_submitEntry中返回cm.Success([]byte(incoming))。", "在submitEntry中返回cm.Success([]byte(incoming))；随后返回cm.Success([]byte(incoming))。"} {
		if got := helperSuccessExampleFailures191(s, flow, bad); len(got) == 0 {
			t.Errorf("scope leaked: %s", bad)
		}
	}
}

func TestV191IdentityPolarityAndFieldsRemainSeparate(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, directCopy187, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	for _, good := range []string{"不能说返回值等于当前输入，实际成功返回accepted。", "“返回值等于当前输入”不符合源码。", "假设返回值等于当前输入，则还需单独核对。", "当raw为accepted时，返回值等于当前输入。", "修复后返回值等于当前输入；当前成功返回accepted。", "写入等于本次raw，成功返回常量accepted。"} {
		if got := responseIdentityFailures191(s, flow, good, "", "", ""); len(got) != 0 {
			t.Errorf("supported or qualified text refused: %s %v", good, got)
		}
	}
	for _, bad := range []string{"写入/返回正是本次raw。", "写入/返回的正是本次入参raw。", "当前写入已独立于历史，返回值等于当前输入。", "不是不能说返回值等于当前输入。", "不能说返回值等于当前输入；但返回值等于当前输入。"} {
		for field := 0; field < 4; field++ {
			texts := [4]string{}
			texts[field] = bad
			if got := responseIdentityFailures191(s, flow, texts[0], texts[1], texts[2], texts[3]); !hasExplanationCheck189(got, "SOURCE_LITERAL_RESPONSE_NOT_CURRENT_INPUT") {
				t.Errorf("assertion escaped field%d: %s %v", field, bad, got)
			}
		}
	}
}

func TestV191CoverageCannotHideContradictionsOrUseUnknownForeignTopics(t *testing.T) {
	s := returnFixture187(t, ackDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
	d := sourceReturnDecision187(SourceReturnChecks(s)[0])
	d.Basis = "成功返回accepted。"
	d.Suggestion = "保持成功返回accepted和原有PutState错误检查。"
	valid := validatedReturnTopics191(s, []SourceReturnDecision{d})
	codes := []string{"RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED", "SOURCE_STATEMENT_ORDER_CONTRADICTED", "UNKNOWN_SDK_PACKAGE_SYMBOL"}
	left, witnesses := composeResponseCoverage191(s, "c", f, codes, valid)
	if len(witnesses) != 1 || len(left) != 2 || left[0] != codes[1] || left[1] != codes[2] {
		t.Fatal("composition hid a real failure", left, witnesses)
	}
	for _, kind := range []string{"missing", "foreign", "duplicate", "invalid-text"} {
		decisions := []SourceReturnDecision{d}
		switch kind {
		case "missing":
			decisions = nil
		case "foreign":
			decisions[0].ID = "foreign"
		case "duplicate":
			decisions = append(decisions, d)
		case "invalid-text":
			decisions[0].Basis = "返回值等于当前输入。"
		}
		left, witnesses = composeResponseCoverage191(s, "c", f, codes, validatedReturnTopics191(s, decisions))
		if len(left) != len(codes) || len(witnesses) != 0 {
			t.Errorf("%s topic granted coverage: %v %v", kind, left, witnesses)
		}
	}
	unknown := returnFixture187(t, "success response requires separate review", canonicalRouter187, responseCaller185, responseHelper185, nil)
	unknownTopics := SourceReturnChecks(unknown)
	if len(unknownTopics) != 1 || unknownTopics[0].Contract != nil {
		t.Fatal("unknown fixture", unknownTopics)
	}
	left, witnesses = composeResponseCoverage191(s, "c", f, codes, unknownTopics)
	if len(left) != len(codes) || len(witnesses) != 0 {
		t.Fatal("unknown/other-source topic granted coverage", left, witnesses)
	}
}

func TestV191PrivateReplayRetains190ChecksAndPromptMultiplicity(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	s.legacyResponseComposition191 = true
	flow := SourceResponsePayloadFlows(s)[0]
	if got := returnContractTextFailuresForSource188(s, *SourceReturnChecks(s)[0].Contract, flow, "", "", "在record中于persist成功后返回cm.Success([]byte(raw))。", ""); !hasExplanationCheck189(got, "SOURCE_RETURN_SUCCESS_EXAMPLE_PARAMETER_NOT_BOUND") {
		t.Fatal("old helper-only behavior changed", got)
	}
	prompt := sourceReturnReviewPrompt(s, sourceFocusedReviewPrompt(s, nil, "base"))
	for _, guide := range []string{responseEventGuide189, sourceReturnAdviceContract188, returnTopicQualityGuide190} {
		if strings.Count(prompt, guide) != 2 {
			t.Fatal("old guide multiplicity changed")
		}
	}
	if strings.Contains(prompt, responseCompositionGuide191) || len(responseEditScopeBindings191(s, flow, "cm.Success([]byte(value))")) != 0 {
		t.Fatal("private190 replay leaked191 metadata")
	}
}

func TestV191HelperParameterDirectionRequiresActualModeNameAndPositiveOccurrence(t *testing.T) {
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flow := SourceResponsePayloadFlows(s)[0]
	good := "在 record 中传入当前输入，使 persist 的成功返回使用其实际参数 value（即当前输入），保留 PutState 错误检查。"
	if !responseAdviceAddressed191(s, flow, good) {
		t.Fatal("positive actual helper parameter direction not covered")
	}
	for _, bad := range []string{"不要让persist的成功返回使用其实际参数value。", "使persist的成功返回使用其实际参数other。", "使persist的成功返回使用其实际参数value_suffix。"} {
		if responseAdviceAddressed191(s, flow, bad) {
			t.Errorf("invalid direction granted coverage: %s", bad)
		}
	}
	if !responseAdviceAddressed191(s, flow, "不要让persist的成功返回使用其实际参数value；随后让persist的成功返回使用其实际参数value。") {
		t.Fatal("later positive occurrence lost")
	}
}
