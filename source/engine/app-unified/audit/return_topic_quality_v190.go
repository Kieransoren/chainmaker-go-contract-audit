package audit

import (
	"go/parser"
	"regexp"
	"strings"
)

func returnTopicQualityEnabled190(s Snapshot) bool {
	return responseExplanationsEnabled189(s) && !s.legacyReturnTopic190
}

func excludedOccurrence190(text string, start, end int) bool {
	if excludedOccurrence189(text, start, end) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t")
	for _, word := range []string{"无需", "无须", "不必", "不需要"} {
		if !strings.HasSuffix(before, word) {
			continue
		}
		stem := strings.TrimSuffix(before, word)
		for _, double := range []string{"不是", "并非", "不能说", "不要"} {
			if strings.HasSuffix(stem, double) {
				return false
			}
		}
		return true
	}
	return false
}

func negativeCodeExample190(text string, start, end int) bool {
	if negativeCodeExample189(text, start, end) || excludedOccurrence190(text, start, end) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t")
	p := regexp.MustCompile(`(?:无需|无须|不必|不需要)(?:改为|改成|替换为|使用|返回)$`)
	loc := p.FindStringIndex(before)
	if loc == nil {
		return false
	}
	for _, d := range []string{"不是", "并非", "不能说", "不要"} {
		if strings.HasSuffix(before[:loc[0]], d) {
			return false
		}
	}
	return true
}

func retainedLiteral190(text, literal string) bool {
	return retainedLiteralWithExclusion189(text, literal, excludedOccurrence190)
}

func responseAdviceAddressed190(s Snapshot, flow ResponsePayloadFlowFact, text string) bool {
	if allowedAckAdvice187(s, Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}, text) {
		return true
	}
	for _, loc := range responseAdviceAction.FindAllStringIndex(text, -1) {
		if !excludedOccurrence190(text, loc[0], loc[1]) && !negativeCodeExample190(text, loc[0], loc[1]) {
			return true
		}
	}
	currentInput := false
	for _, c := range SourceReturnChecks(s) {
		currentInput = currentInput || c.FlowID == flow.ID && c.Contract != nil && c.Contract.Mode == "CURRENT_INPUT"
	}
	if !currentInput {
		return false
	}
	// Existing exact-parameter code coverage is retained, with modern polarity.
	p := regexp.MustCompile(`(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success\(\[\]byte\(` + regexp.QuoteMeta(flow.Parameter) + `\)\)`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		if !negativeCodeExample190(text, loc[0], loc[1]) && !quotedInvalidSDKReference(text, loc[0], loc[1]) {
			if _, err := parser.ParseExpr(text[loc[0]:loc[1]]); err == nil {
				return true
			}
		}
	}
	// A finite positive direction about the actual helper's Success is coverage,
	// not evidence that a compiled edit implements it. Require this bound mode.
	p = regexp.MustCompile(regexp.QuoteMeta(flow.Helper) + `(?:的)?(?:成功时|成功分支|成功返回|Success(?:载荷)?)[^。；;\n，,]{0,16}(?:应|应该|须|必须)(?:返回|回显)(?:本次|当前)输入`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		if !excludedOccurrence190(text, loc[0], loc[1]) && !negatedEventClause189(text, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

// This is shared by main findings and source-return topics. Adding a missing
// check is different from asserting/preserving one that already exists.
func discardedErrorTextFailures190(flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string) []RepairFieldFailure {
	if flow.SDKErrorMode != "DISCARDED" {
		return nil
	}
	out := []RepairFieldFailure{}
	helper := regexp.QuoteMeta(flow.Helper)
	existing := regexp.MustCompile(`(?:保留|保持)[^。；;\n，,]{0,20}(?:` + helper + `[^。；;\n，,]{0,16}|(?:对)?PutState(?:的)?)(?:错误(?:的)?(?:检查|处理|传播))|` + helper + `(?:中|内|里)(?:已|已经)(?:检查|处理|捕获|判断)`)
	nonexistent := regexp.MustCompile(`(?:成功响应|成功返回|Success)[^。；;\n，,]{0,12}(?:先于|早于)[^。；;\n，,]{0,12}(?:判断|检查)`)
	for _, v := range []struct{ field, text string }{{"reason", reason}, {"preconditions", preconditions}, {"suggestion", suggestion}, {"basis", basis}} {
		text := strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(v.text)
		for _, loc := range existing.FindAllStringIndex(text, -1) {
			fragment := text[loc[0]:loc[1]]
			adding := strings.Contains(fragment, "添加") || strings.Contains(fragment, "新增") || strings.Contains(fragment, "补充")
			if !adding && !excludedOccurrence190(text, loc[0], loc[1]) && !negatedEventClause189(text, loc[0], loc[1]) {
				out = append(out, RepairFieldFailure{v.field, "RESPONSE_DISCARDED_ERROR_CHECK_NOT_PRESENT", v.text})
				break
			}
		}
		for _, loc := range nonexistent.FindAllStringIndex(text, -1) {
			if !negatedEventClause189(text, loc[0], loc[1]) && !excludedOccurrence190(text, loc[0], loc[1]) {
				out = append(out, RepairFieldFailure{v.field, "RESPONSE_ERROR_JUDGMENT_EVENT_NOT_PRESENT", v.text})
				break
			}
		}
	}
	return out
}

func returnTopicFieldFailures190(s Snapshot, flow ResponsePayloadFlowFact, d SourceReturnDecision) []RepairFieldFailure {
	if !returnTopicQualityEnabled190(s) {
		return nil
	}
	// Internal text carrier for the bound flow; never added as a risk finding.
	f := Finding{Category: "CM-G03", Evidence: flow.CallerDefinition, Reason: d.Basis, Preconditions: d.Preconditions, Suggestion: d.Suggestion}
	// Topic IDs/mode already bind the literal relation; main-finding wording
	// coverage obligations are not mandatory extra sentences for a typed topic.
	out := discardedErrorTextFailures190(flow, d.Basis, d.Preconditions, d.Suggestion, "")
	out = append(out, sourceAssertionFailures192(s, f, "")...)
	return append(out, responseExplanationFieldFailures189(s, f, "")...)
}

const returnTopicQualityGuide190 = ` RESPONSE TEXT QUALITY: standalone return_contract_decisions use the SAME source-event order, memory-lifetime and SDK-error-mode bounds as candidate prose, including zero base findings. A DISCARDED PutState error is not an existing check: recommend ADDING it; never preserve/assert a nonexistent check or say Success precedes a judgment absent from source. For CURRENT_INPUT with literal Success, explicitly state the positive action on the actual helper's success payload, while caller changes supply the current input. For CONSTANT_ACK keep its declared literal; 无需/不必改为 are not positive echo proposals. Use consistent edit alternatives: either value:=raw;return persist(value), or return persist(raw), not an unused local followed by the other alternative. These are source/text checks, not compilation, execution or policy approval. `

func returnTopicQualityPrompt190(s Snapshot, base string) string {
	if returnTopicQualityEnabled190(s) && len(SourceResponsePayloadFlows(s)) > 0 {
		return appendResponseGuide191(s, base, returnTopicQualityGuide190)
	}
	return base
}
