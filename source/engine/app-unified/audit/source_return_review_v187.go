package audit

import (
	"fmt"
	"regexp"
	"strings"
)

var sourceAckPermission187 = regexp.MustCompile(`(?:业务声明|业务|声明)(?:明确)?(?:允许|认可|约定)(?:的)?(?:该|此)?(?:固定|常量|字面量)(?:确认|响应|返回)?`)

func excludedOccurrence187(text string, start int) bool {
	before := text[:start]
	for _, word := range []string{"不要认为", "不能认定", "不能说", "不应声称", "不代表", "未声称", "并非", "不是", "不要", "不应", "不能", "若", "如果", "假设", "仅当"} {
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

func retainedLiteral187(text, literal string) bool {
	text = strings.NewReplacer("`", "", " ", "", "\t", "").Replace(text)
	literalPattern := regexp.QuoteMeta(literal)
	if literal == "" {
		literalPattern = `(?:""|空串|空字符串)`
	}
	pattern := regexp.MustCompile(`(?:保留|保持|不改变|不更改|不修改)(?:原有的?|已有的?|现有的?)?(?:成功(?:响应|返回)(?:的)?|(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success|返回(?:的)?(?:字面量|常量)|字面量)[^。；;\n]{0,24}` + literalPattern + `|(?:成功时)?仍(?:然)?返回(?:字面量|常量)?["“]*` + literalPattern)
	for _, loc := range pattern.FindAllStringIndex(text, -1) {
		if !excludedOccurrence187(text, loc[0]) {
			return true
		}
	}
	return false
}

func returnContractTextFailures187(contract SourceReturnContract, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string) []RepairFieldFailure {
	return returnContractTextFailuresConfigured187(contract, flow, reason, preconditions, suggestion, basis, false)
}

func returnContractTextFailuresConfigured187(contract SourceReturnContract, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string, modern bool) []RepairFieldFailure {
	return returnContractTextFailuresPolicy190(contract, flow, reason, preconditions, suggestion, basis, modern, false)
}

func returnContractTextFailuresPolicy190(contract SourceReturnContract, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string, modern, quality bool) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	excluded := func(text string, start, end int) bool {
		if quality {
			return excludedOccurrence190(text, start, end)
		}
		if modern {
			return excludedOccurrence189(text, start, end)
		}
		return excludedOccurrence187(text, start)
	}
	if contract.Mode == "CONSTANT_ACK" {
		text := strings.NewReplacer("`", "", " ", "", "\t", "").Replace(suggestion)
		parameter := regexp.QuoteMeta(flow.Parameter)
		pattern := regexp.MustCompile(`(?:改为|改成|修改为|替换为)(?:(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success\(\[\]byte\((?:` + parameter + `|raw)\)\)|\[\]byte\((?:` + parameter + `|raw)\)|回显(?:本次|当前)?输入|(?:本次|当前)输入(?:原值)?)|(?:成功响应|成功返回|成功载荷|返回载荷)[^。；;\n，,]{0,16}(?:应|应该|须|必须)(?:返回|回显)(?:本次|当前)输入`)
		for _, loc := range pattern.FindAllStringIndex(text, -1) {
			if !excluded(text, loc[0], loc[1]) {
				out = append(out, RepairFieldFailure{"suggestion", "SOURCE_RETURN_INPUT_ECHO_CONTRADICTS_ACK_DECLARATION", suggestion})
			}
		}
		return out
	}
	if contract.Mode != "CURRENT_INPUT" || flow.SuccessLiteral == nil {
		return out
	}
	for _, v := range []struct{ field, text string }{{"reason", reason}, {"preconditions", preconditions}, {"basis", basis}} {
		for _, loc := range sourceAckPermission187.FindAllStringIndex(v.text, -1) {
			if !excluded(v.text, loc[0], loc[1]) {
				out = append(out, RepairFieldFailure{v.field, "SOURCE_RETURN_ACK_PERMISSION_CONTRADICTS_DECLARATION", v.text})
			}
		}
	}
	retained := retainedLiteral187(suggestion, *flow.SuccessLiteral)
	if modern {
		retained = retainedLiteral189(suggestion, *flow.SuccessLiteral)
	}
	if quality {
		retained = retainedLiteral190(suggestion, *flow.SuccessLiteral)
	}
	if retained {
		out = append(out, RepairFieldFailure{"suggestion", "SOURCE_RETURN_CONSTANT_RETENTION_CONTRADICTS_DECLARATION", suggestion})
	}
	return out
}

func sourceReturnFieldFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, flow := range responsePayloadsForFinding(s, f) {
		for _, check := range SourceReturnChecks(s) {
			if check.FlowID == flow.ID && check.Contract != nil {
				out = append(out, returnContractTextFailuresForSource188(s, *check.Contract, flow, f.Reason, f.Preconditions, f.Suggestion, basis)...)
			}
		}
	}
	return out
}

func allowedAckAdvice187(s Snapshot, f Finding, text string) bool {
	for _, flow := range responsePayloadsForFinding(s, f) {
		if flow.SuccessLiteral == nil {
			continue
		}
		for _, check := range SourceReturnChecks(s) {
			if check.FlowID == flow.ID && check.Contract != nil && check.Contract.Mode == "CONSTANT_ACK" && check.Contract.Constant != nil && *check.Contract.Constant == *flow.SuccessLiteral && retainedLiteralForSource188(s, text, *flow.SuccessLiteral) {
				return true
			}
		}
	}
	return false
}

func applySourceReturnReview(s Snapshot, records []SourceReturnCheck, decisions []SourceReturnDecision) ([]SourceReturnCheck, error) {
	out := append([]SourceReturnCheck{}, records...)
	byID := map[string]SourceReturnDecision{}
	for _, d := range decisions {
		if _, exists := byID[d.ID]; exists {
			return out, fmt.Errorf("SOURCE_RETURN_DUPLICATE_ID")
		}
		byID[d.ID] = d
	}
	flows := map[string]ResponsePayloadFlowFact{}
	for _, f := range SourceResponsePayloadFlows(s) {
		flows[f.ID] = f
	}
	bad := false
	for i, c := range records {
		d, ok := byID[c.ID]
		if !ok {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "SOURCE_RETURN_REVIEW_MISSING")
			bad = true
			continue
		}
		delete(byID, c.ID)
		out[i].Proposal = &d
		out[i].EditScopeBindings = responseEditScopeBindings191(s, flows[c.FlowID], d.Suggestion)
		valid := d.FlowID == c.FlowID
		if c.Contract == nil {
			valid = false
		} else {
			valid = valid && d.DeclarationID == c.Contract.ID && d.Mode == c.Contract.Mode
			if c.SourceStatus == "RETURN_MISMATCH" {
				valid = valid && d.Disposition == "source_mismatch"
			} else if c.SourceStatus == "RETURN_MATCH_WITHIN_SCOPE" {
				valid = valid && d.Disposition == "source_consistent"
			} else {
				valid = false
			}
			for _, failure := range returnContractTextFailuresForSource188(s, *c.Contract, flows[c.FlowID], d.Basis, d.Preconditions, d.Suggestion, "") {
				out[i].Checks = append(out[i].Checks, failure.Check)
				valid = false
			}
			for _, failure := range returnTopicFieldFailures190(s, flows[c.FlowID], d) {
				out[i].Checks = append(out[i].Checks, failure.Check)
				valid = false
			}
		}
		for _, text := range []string{d.Basis, d.Preconditions, d.Suggestion} {
			if strings.TrimSpace(text) == "" || len(text) > 2200 || len(sdkTextChecks(s, text, sdkReference(s))) > 0 {
				valid = false
			}
			for _, unsupported := range []string{"补丁已验证", "已在链上验证", "外部策略已批准", "已确认全合约安全"} {
				if strings.Contains(text, unsupported) {
					valid = false
				}
			}
		}
		if !valid {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "SOURCE_RETURN_DECLARATION_OR_REVIEW_UNRESOLVED")
			bad = true
			continue
		}
		out[i].Status = "SOURCE_RELATION_REVIEW_REQUIRED"
		if c.SourceStatus == "RETURN_MISMATCH" {
			out[i].Status = "SOURCE_MISMATCH_REVIEW_REQUIRED"
		}
	}
	if bad || len(byID) > 0 {
		return out, fmt.Errorf("SOURCE_RETURN_REVIEW_INCOMPLETE_OR_FOREIGN")
	}
	return out, nil
}

func sourceReturnReviewPrompt(s Snapshot, base string) string {
	base = sourceEventPrompt189(s, base)
	base = returnTopicQualityPrompt190(s, base)
	base = responseCompositionPrompt191(s, base)
	base = responsePredicatePrompt192(s, base)
	if len(SourceReturnChecks(s)) == 0 {
		return base
	}
	base = strings.Replace(base, "claims and business_decisions are additionally allowed as specified below; no other fields.", "claims, business_decisions and return_contract_decisions are additionally allowed as specified below; no other fields.", 1)
	if returnAdviceEnabled188(s) {
		return appendResponseGuide191(s, base+sourceReturnReviewContract, sourceReturnAdviceContract188)
	}
	return base + sourceReturnReviewContract
}

const sourceReturnReviewContract = ` ADDITIONAL required output return_contract_decisions: for EVERY source_return_checks.check_id return {check_id,disposition:"source_mismatch|source_consistent|unresolved",declaration_id:"copied source_stated_contract.declaration_id or omit if unknown",payload_fact_id:"copied ID",return_mode:"CURRENT_INPUT|CONSTANT_ACK|UNKNOWN",basis,preconditions,suggestion}. Copy the ACTUAL bound mode; never infer that an acknowledgement is permitted from the mere presence of a constant Success. RETURN_MISMATCH supports source_mismatch only; RETURN_MATCH_WITHIN_SCOPE supports source_consistent only; UNKNOWN_* stays unresolved with mode UNKNOWN when no contract. These SOURCE COMMENT requirements have UNCONFIRMED external business authority: explain only relative to them, do not assert user approval or whole-contract safety. Keep each Chinese text field concise (1-2 sentences), actual SDK-success/source-only conditions and actual error checks. Advice must change the actual Success payload when echo is required, preserve explicit permitted constant acknowledgements, and never claim tested patches. A zero-base-finding return mismatch belongs HERE; keep decisions:[] and never invent a base category or BIZ-R01. io_/rc_/iocase_/rf_ IDs are not ordinary claims.fact_id or precondition_cases. This model review never approves semantics or fixes. `
