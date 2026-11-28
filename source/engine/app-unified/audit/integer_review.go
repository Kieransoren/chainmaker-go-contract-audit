package audit

import (
	"go/ast"
	"go/token"
	"strings"
)

func isIntegerParser(symbol string) bool {
	switch symbol {
	case "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint":
		return true
	}
	return false
}

const integerParseReason = "代码丢弃整数解析返回的错误，后续可能继续使用解析结果。"
const integerParsePremise = "输入文本格式不合法或数值超出解析类型范围，且后续路径使用了返回值。"
const integerParseFix = "保留并检查解析错误，失败时在使用该整数前返回。对解析成功的输入按已有业务约束校验范围，保留合法值的处理方式。"
const integerDecrementReason = "整数解析错误被丢弃，紧接着对解析返回的数值执行了递减。"
const integerDecrementPremise = "输入文本格式不合法或超出解析类型范围时，解析返回错误，下一条递减仍会执行。"
const integerDecrementFix = "接收并检查解析错误，失败时在递减前返回。解析成功后先检查数值是否允许减一并满足已有业务范围，再执行原递减操作。"

// A later decrement of a different binding or on a different branch is not an
// immediate use. Only use the more specific text when both statements are adjacent.
func integerParseAdvice(fn *ast.FuncDecl, assign *ast.AssignStmt) (string, string, string) {
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || id.Obj == nil || fn.Body == nil {
		return integerParseReason, integerParsePremise, integerParseFix
	}
	adjacent := false
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if adjacent {
			return false
		}
		block, ok := node.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i, stmt := range block.List {
			if stmt != assign || i+1 == len(block.List) {
				continue
			}
			next, ok := block.List[i+1].(*ast.IncDecStmt)
			if ok && next.Tok == token.DEC {
				value, ok := next.X.(*ast.Ident)
				adjacent = ok && value.Obj == id.Obj
			}
			break
		}
		return !adjacent
	})
	if adjacent {
		return integerDecrementReason, integerDecrementPremise, integerDecrementFix
	}
	return integerParseReason, integerParsePremise, integerParseFix
}

func typedIntegerFinding(f Finding) bool {
	return f.Category == "CM-G05" && f.Origin == "RULE" && f.Kind == "EXACT" && isIntegerParser(f.Fact) &&
		(f.Reason == integerParseReason || f.Reason == integerDecrementReason)
}

const emptyReviewClaimContract = " The candidate IDs label decisions only. Every supplied required_claim_facts and required_transfer_facts list is empty. For every decision return claims:[] and omit transfer_claims. The observed parser returns an integer. Review the source order, error and permitted business range in Chinese. If all three submitted text fields are sound, accept with a short source-specific basis and no patch. Otherwise revise only the incorrect fields."

func emptyClaimReviewPrompt(prompt string, data map[string]interface{}) string {
	rows, ok := data["candidates"].([]map[string]interface{})
	if !ok || len(rows) == 0 || !reviewHasNoTransferInputs(data) {
		return prompt
	}
	for _, row := range rows {
		f, ok := row["finding"].(Finding)
		facts, present := row["required_claim_facts"].([]map[string]string)
		if !ok || !typedIntegerFinding(f) || !present || len(facts) != 0 {
			return prompt
		}
	}
	return strings.Replace(prompt, structuredSourceClaimContract, emptyReviewClaimContract, 1)
}

// Reject affirmative float-specific directions in a decision about a source-bound
// integer parse. Mere mention of a literal or an explicit exclusion is not enough.
func inappropriateFloatAdvice(original, proposed Finding, basis string) bool {
	if !typedIntegerFinding(original) {
		return false
	}
	for _, field := range []string{proposed.Reason, proposed.Preconditions, proposed.Suggestion, basis} {
		for _, sentence := range strings.FieldsFunc(strings.ToLower(field), func(r rune) bool { return strings.ContainsRune("。；;！？!?\n，,", r) }) {
			excluded := false
			for _, term := range []string{"无需", "不需", "不应", "不必", "不用", "无须", "不适用", "不涉及", "does not", "do not", "not needed", "unnecessary"} {
				if strings.Contains(sentence, term) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
			for _, direction := range []string{"对浮点 nan/inf 的检查", "检查浮点解析结果", "浮点 nan/inf 还需单独检查",
				"浮点输入还需拒绝非有限值", "校验解析结果是否为nan", "检查解析结果是否为nan",
				"reject non-finite floating-point results", "check the floating-point result for nan"} {
				if strings.Contains(sentence, direction) {
					return true
				}
			}
		}
	}
	return false
}
