package audit

import (
	"go/ast"
	"go/parser"
	"regexp"
	"strings"
)

var rejectedListPrefix = regexp.MustCompile(`(?:被(?:范围检查|范围校验|检查)?拒绝|未通过(?:范围检查|范围校验)?)(?:的(?:越界)?输入)?[（(]\s*$`)
var rejectedListSuffix = regexp.MustCompile(`^[）)]\s*(?:不能构成绕过|不构成绕过|无法绕过|不是绕过)`)
var completeRejectedListSuffix = regexp.MustCompile(`^[）)]\s*(?:不能构成绕过|不构成绕过|无法绕过|不是绕过)\s*$`)

// A finite, list-local negative construction. It still must be recomputed for
// EACH numeric input. Negation elsewhere cannot license this list or a later
// affirmative bypass; mappings and machine flags are independently checked.
func locallyRejectedExampleList(sentence string, loc []int) bool {
	return rejectedExampleListConfigured(sentence, loc, false)
}

func rejectedExampleListConfigured(sentence string, loc []int, legacy bool) bool {
	before := []rune(sentence[:loc[0]])
	if len(before) > 32 {
		before = before[len(before)-32:]
	}
	after := sentence[loc[1]:]
	suffix := completeRejectedListSuffix
	if legacy {
		suffix = rejectedListSuffix
	}
	return rejectedListPrefix.MatchString(string(before)) && suffix.MatchString(after) && !machineAffirmativeBypass.MatchString(after)
}

// Remove only a complete Go GetState(two arguments) invocation from the status
// phrase. Parentheses and quotes inside arguments cannot become success words.
// Unknown/malformed calls remain unproved; we never truncate into a success.
func normalizedReadCalls(text string) (string, bool) {
	var out strings.Builder
	for {
		at := strings.Index(text, "GetState(")
		if at < 0 {
			out.WriteString(text)
			return out.String(), true
		}
		out.WriteString(text[:at])
		start := at + len("GetState")
		depth := 0
		quote := byte(0)
		escaped := false
		end := -1
		for i := start; i < len(text) && i-start <= 2048; i++ {
			c := text[i]
			if quote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' && quote != '`' {
					escaped = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' || c == '`' {
				quote = c
				continue
			}
			if c == '(' {
				depth++
				if depth > 8 {
					return "", false
				}
			}
			if c == ')' {
				depth--
				if depth == 0 {
					end = i + 1
					break
				}
			}
		}
		if end < 0 {
			return "", false
		}
		expr, err := parser.ParseExpr(text[at:end])
		if err != nil {
			return "", false
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 || call.Ellipsis.IsValid() {
			return "", false
		}
		out.WriteString("GetState")
		text = text[end:]
	}
}

func readSuccessSpecified(text string) bool {
	text = strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(text)
	text, ok := normalizedReadCalls(text)
	return ok && legacyReadSuccessSpecified(text)
}
