package audit

import (
	"go/parser"
	"regexp"
	"strings"
)

// Occurrence-local polarity: a prohibition never suppresses a later proposal.
func excludedOccurrence189(text string, start, end int) bool {
	if attributedBoundsCriticismConfigured(text, start, end, false) {
		return true
	}
	if excludedOccurrence187(text, start) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t")
	for _, word := range []string{"不得", "禁止", "不允许"} {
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

func negativeCodeExample189(text string, start, end int) bool {
	if negativeCodeExample188(text, start) || excludedOccurrence189(text, start, end) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t")
	p := regexp.MustCompile(`(?:不要|不应|不能|不得|禁止|不允许)(?:改为|改成|替换为|使用|返回)$`)
	loc := p.FindStringIndex(before)
	if loc == nil {
		return false
	}
	stem := before[:loc[0]]
	for _, d := range []string{"不是", "并非", "不能说", "不要"} {
		if strings.HasSuffix(stem, d) {
			return false
		}
	}
	return true
}

func retainedLiteral189(text, literal string) bool {
	return retainedLiteralWithExclusion189(text, literal, excludedOccurrence189)
}

func retainedLiteralWithExclusion189(text, literal string, excluded func(string, int, int) bool) bool {
	// This intentionally retains the finite historical wording coverage; only
	// occurrence polarity changes. Literal contents are never rewritten.
	text = strings.NewReplacer("`", "", " ", "", "\t", "").Replace(text)
	lit := regexp.QuoteMeta(literal)
	if literal == "" {
		lit = `(?:""|空串|空字符串)`
	}
	patterns := []string{
		`(?:保留|保持|不改变|不更改|不修改)(?:原有的?|已有的?|现有的?)?(?:成功(?:响应|返回)(?:的)?|(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success|返回(?:的)?(?:字面量|常量)|字面量)[^。；;\n]{0,24}` + lit + `|(?:成功时)?仍(?:然)?返回(?:字面量|常量)?["“]*` + lit,
		`成功(?:返回|响应|载荷)(?:仍|仍然)?(?:为|是)(?:字面量|常量)?["“]*` + lit + `(?:["”]|[，,。；;]|$)`,
	}
	for _, p := range patterns {
		for _, loc := range regexp.MustCompile(p).FindAllStringIndex(text, -1) {
			end := loc[1]
			for end > loc[0] {
				last := text[end-1 : end]
				if last == "," || last == ";" || last == "\"" {
					end--
					continue
				}
				break
			}
			if !excluded(text, loc[0], end) {
				return true
			}
		}
	}
	return false
}

func responseAdviceAddressed189(s Snapshot, flow ResponsePayloadFlowFact, text string) bool {
	if allowedAckAdvice187(s, Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}, text) {
		return true
	}
	for _, loc := range responseAdviceAction.FindAllStringIndex(text, -1) {
		if !excludedOccurrence189(text, loc[0], loc[1]) && !negativeCodeExample189(text, loc[0], loc[1]) {
			return true
		}
	}
	// A parsed example of the actual existing parameter is concrete coverage,
	// relative only to a bound CURRENT_INPUT policy. It is not patch approval.
	currentInput := false
	for _, c := range SourceReturnChecks(s) {
		currentInput = currentInput || c.FlowID == flow.ID && c.Contract != nil && c.Contract.Mode == "CURRENT_INPUT"
	}
	if !currentInput {
		return false
	}
	compact := strings.NewReplacer(" ", "", "\t", "", "\r", "").Replace(text)
	expected := regexp.MustCompile(`(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success\(\[\]byte\(` + regexp.QuoteMeta(flow.Parameter) + `\)\)`)
	for _, loc := range expected.FindAllStringIndex(compact, -1) {
		if !negativeCodeExample189(compact, loc[0], loc[1]) && !quotedInvalidSDKReference(compact, loc[0], loc[1]) {
			if _, err := parser.ParseExpr(compact[loc[0]:loc[1]]); err == nil {
				return true
			}
		}
	}
	return false
}

// Return applicability is weaker than interpreting a return requirement. This
// filter only excludes leading Business comments with NO return/response intent.
// An explicit but ambiguous response, malformed header or route stays unknown.
var returnIntent189 = regexp.MustCompile(`(?i)\b(?:return\w*|response\w*|acknowledg\w*|echo\w*)\b|返回|响应|回显|确认值`)

func sourceReturnApplicable189(s Snapshot) bool {
	seen := false
	for _, f := range s.Manifest.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		if !strings.Contains(string(f.Data), "// Business:") {
			continue
		}
		seen = true
		_, text, ok := leadingBusinessDeclaration(f)
		if !ok || returnIntent189.MatchString(text) {
			return true
		}
	}
	return !seen
}
