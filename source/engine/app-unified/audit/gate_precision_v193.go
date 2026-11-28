package audit

import (
	"regexp"
	"strings"
)

func gatePrecisionEnabled193(s Snapshot) bool {
	return responsePredicatesEnabled192(s) && !s.legacyGatePrecision193
}

// Preconditions normally describe selected runtime valuations, not source
// assignments. A literal source assertion in this field needs an explicit
// current-code cue in the SAME clause. Fenced examples alone are insufficient.
func sourceAssignmentClaim193(s Snapshot, field, text string, start int) bool {
	if !gatePrecisionEnabled193(s) || field != "preconditions" {
		return true
	}
	before := text[:start]
	if cut := strings.LastIndexAny(before, "。；;\n"); cut >= 0 {
		before = before[cut:]
	}
	return regexp.MustCompile(`(?:当前源码|实际源码|源码|源语句|实际代码|当前实现|原实现|原代码)[^。；;\n]{0,40}$`).MatchString(before)
}

// Positive retention is bound to the actual helper and actual literal. This
// recognizes a finite action, not an approval of an arbitrary recommendation.
func helperLiteralRetention193(s Snapshot, flow ResponsePayloadFlowFact, text string) bool {
	if !gatePrecisionEnabled193(s) || flow.SourceDigest != s.Digest || flow.SuccessLiteral == nil || ValidateEvidence(s, flow.SuccessReturn) != nil {
		return false
	}
	text = strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(text)
	literal := regexp.QuoteMeta(*flow.SuccessLiteral)
	if *flow.SuccessLiteral == "" {
		literal = `(?:""|空串|空字符串)`
	}
	pattern := regexp.MustCompile(`(?:保留|保持)(?:原有的?|已有的?|现有的?)?` + regexp.QuoteMeta(flow.Helper) + `(?:中|内|里)?(?:的)?成功(?:时|路径|分支|返回|响应|载荷)(?:所返回的|返回的|的|返回)?(?:字面量|常量)?["“]*(` + literal + `)(?:["”]|[^A-Za-z0-9_]|$)`)
	for _, loc := range pattern.FindAllStringSubmatchIndex(text, -1) {
		// End at the literal, before its closing quote or prose delimiter,
		// so quoted criticism and each later action have distinct scope.
		end := loc[3]
		if !excludedOccurrence190(text, loc[0], end) && !negatedEventClause189(text, loc[0], end) && !quotedNonAdvice193(text, loc[0], end) {
			return true
		}
	}
	return false
}

func quotedNonAdvice193(text string, start, end int) bool {
	for _, q := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], q[0])
		if open < 0 || start-open > 512 || strings.LastIndex(text[:start], q[1]) > open {
			continue
		}
		close := strings.Index(text[end:], q[1])
		if close >= 0 && close <= 512 && regexp.MustCompile(`^(?:并非|不是|不应作为|不作为)(?:修复)?建议`).MatchString(strings.TrimSpace(text[end+close+len(q[1]):])) {
			return true
		}
	}
	return false
}

func sourceAckRetention193(s Snapshot, flow ResponsePayloadFlowFact, text string) bool {
	if !helperLiteralRetention193(s, flow, text) {
		return false
	}
	for _, check := range SourceReturnChecks(s) {
		c := check.Contract
		if check.SourceDigest == s.Digest && check.FlowID == flow.ID && c != nil && c.SourceDigest == s.Digest && c.Mode == "CONSTANT_ACK" && c.Constant != nil && *c.Constant == *flow.SuccessLiteral {
			return true
		}
	}
	return false
}

func literalRetentionFailures193(s Snapshot, contract SourceReturnContract, flow ResponsePayloadFlowFact, suggestion string) []RepairFieldFailure {
	if contract.Mode == "CURRENT_INPUT" && helperLiteralRetention193(s, flow, suggestion) {
		return []RepairFieldFailure{{"suggestion", "SOURCE_RETURN_CONSTANT_RETENTION_CONTRADICTS_DECLARATION", suggestion}}
	}
	return nil
}
