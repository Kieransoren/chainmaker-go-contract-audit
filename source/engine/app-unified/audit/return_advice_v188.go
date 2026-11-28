package audit

import (
	"go/ast"
	"go/parser"
	"regexp"
	"strings"
)

func returnAdviceEnabled188(s Snapshot) bool {
	return !s.legacyReturnContracts && !s.legacyReturnAdvice188
}

// This recognizes simple examples for replacing the EXISTING helper Success.
// It is not a typechecker for arbitrary suggested patches or function rewrites.
var successExample188 = regexp.MustCompile(`(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success\(\[\]byte\([A-Za-z_][A-Za-z0-9_]*\)\)`)
var negativeCodePrefix188 = regexp.MustCompile(`(?:不要|不应|不能)(?:改为|改成|替换为|使用|返回)$`)

func negativeCodeExample188(text string, start int) bool {
	before := strings.TrimRight(text[:start], "`\"“「")
	loc := negativeCodePrefix188.FindStringIndex(before)
	if loc == nil {
		return false
	}
	stem := before[:loc[0]]
	for _, double := range []string{"不是", "并非", "不能说", "不要"} {
		if strings.HasSuffix(stem, double) {
			return false
		}
	}
	return true
}

func helperSuccessExampleFailures188(flow ResponsePayloadFlowFact, suggestion string) []RepairFieldFailure {
	return helperSuccessExampleFailuresConfigured188(flow, suggestion, false)
}

func helperSuccessExampleFailuresConfigured188(flow ResponsePayloadFlowFact, suggestion string, modern bool) []RepairFieldFailure {
	return helperSuccessExampleFailuresPolicy190(flow, suggestion, modern, false)
}

func helperSuccessExampleFailuresPolicy190(flow ResponsePayloadFlowFact, suggestion string, modern, quality bool) []RepairFieldFailure {
	text := strings.NewReplacer(" ", "", "\t", "", "\r", "").Replace(suggestion)
	out := []RepairFieldFailure{}
	for _, loc := range successExample188.FindAllStringIndex(text, -1) {
		negative := negativeCodeExample188(text, loc[0])
		if modern {
			negative = negativeCodeExample189(text, loc[0], loc[1])
		}
		if quality {
			negative = negativeCodeExample190(text, loc[0], loc[1])
		}
		if negative || attributedBoundsCriticismConfigured(text, loc[0], loc[1], false) || quotedInvalidSDKReference(text, loc[0], loc[1]) {
			continue
		}
		expr, err := parser.ParseExpr(text[loc[0]:loc[1]])
		if err != nil {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			continue
		}
		conversion, ok := call.Args[0].(*ast.CallExpr)
		if !ok || len(conversion.Args) != 1 {
			continue
		}
		id, ok := conversion.Args[0].(*ast.Ident)
		if !ok {
			continue
		}
		if id.Name != flow.Parameter {
			out = append(out, RepairFieldFailure{"suggestion", "SOURCE_RETURN_SUCCESS_EXAMPLE_PARAMETER_NOT_BOUND", suggestion})
		}
	}
	return out
}

func retainedLiteral188(text, literal string) bool {
	if retainedLiteral187(text, literal) {
		return true
	}
	text = strings.NewReplacer("`", "", " ", "", "\t", "").Replace(text)
	lit := regexp.QuoteMeta(literal)
	if literal == "" {
		lit = `(?:""|空串|空字符串)`
	}
	p := regexp.MustCompile(`成功(?:返回|响应|载荷)(?:仍|仍然)?(?:为|是)(?:字面量|常量)?["“]*` + lit + `(?:["”]|[，,。；;]|$)`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		if !excludedOccurrence187(text, loc[0]) {
			return true
		}
	}
	return false
}

func returnContractTextFailuresForSource188(s Snapshot, contract SourceReturnContract, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string) []RepairFieldFailure {
	if responseCompositionEnabled191(s) {
		out := returnContractTextFailuresPolicy190(contract, flow, reason, preconditions, suggestion, basis, true, true)
		out = append(out, helperSuccessExampleFailures191(s, flow, suggestion)...)
		out = append(out, predicateTextFailures192(s, flow, reason, preconditions, suggestion, basis)...)
		out = append(out, literalRetentionFailures193(s, contract, flow, suggestion)...)
		return append(out, responseIdentityFailures191(s, flow, reason, preconditions, suggestion, basis)...)
	}
	if returnTopicQualityEnabled190(s) {
		out := returnContractTextFailuresPolicy190(contract, flow, reason, preconditions, suggestion, basis, true, true)
		return append(out, helperSuccessExampleFailuresPolicy190(flow, suggestion, true, true)...)
	}
	if responseExplanationsEnabled189(s) {
		out := returnContractTextFailuresConfigured187(contract, flow, reason, preconditions, suggestion, basis, true)
		return append(out, helperSuccessExampleFailuresConfigured188(flow, suggestion, true)...)
	}
	out := returnContractTextFailures187(contract, flow, reason, preconditions, suggestion, basis)
	if !returnAdviceEnabled188(s) {
		return out
	}
	out = append(out, helperSuccessExampleFailures188(flow, suggestion)...)
	if contract.Mode == "CURRENT_INPUT" && flow.SuccessLiteral != nil && retainedLiteral188(suggestion, *flow.SuccessLiteral) && !retainedLiteral187(suggestion, *flow.SuccessLiteral) {
		out = append(out, RepairFieldFailure{"suggestion", "SOURCE_RETURN_CONSTANT_RETENTION_CONTRADICTS_DECLARATION", suggestion})
	}
	return out
}

func retainedLiteralForSource188(s Snapshot, text, literal string) bool {
	if returnTopicQualityEnabled190(s) {
		return retainedLiteral190(text, literal)
	}
	if responseExplanationsEnabled189(s) {
		return retainedLiteral189(text, literal)
	}
	if returnAdviceEnabled188(s) {
		return retainedLiteral188(text, literal)
	}
	return retainedLiteral187(text, literal)
}

const sourceReturnAdviceContract188 = ` HELPER EDIT SCOPE: a suggested replacement for the existing helper Success must use that helper's ACTUAL helper_parameter from response_payload_flows. A caller-only raw, history or value with a different helper parameter is not in that existing scope. Use caller changes to pass the current input separately, then the real helper parameter in Success. Explicit whole-function renaming requires a concrete reviewed patch; never assume an unmentioned rename. Preserve checked errors or add missing checks as source requires. These simple source/example checks are not compilation or patch verification. `
