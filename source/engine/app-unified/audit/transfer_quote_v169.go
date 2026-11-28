package audit

import (
	"regexp"
	"strings"
)

// Finite recognition of an attributed, quoted false claim being criticized.
// Only the enclosed match is excluded; an affirmative clause outside the quote
// still needs verification. Merely putting an assertion in quotes is not enough.
func quotedTransferCounterclaim(clause string, start, end int) bool {
	if critic, negated := attributedQuotedCriticism222(clause, start, end); critic {
		return !negated
	}
	for _, pair := range [][2]string{{"“", "”"}, {"‘", "’"}, {"\"", "\""}} {
		at := 0
		for at < len(clause) {
			i := strings.Index(clause[at:], pair[0])
			if i < 0 {
				break
			}
			open := at + i
			content := open + len(pair[0])
			j := strings.Index(clause[content:], pair[1])
			if j < 0 {
				break
			}
			close := content + j
			at = close + len(pair[1])
			if start < content || end > close {
				continue
			}
			prefix := clause[:open]
			attributed := false
			for _, word := range []string{"原草稿", "原文", "原报告", "原表述", "先前说法"} {
				attributed = attributed || strings.Contains(prefix, word)
			}
			if !attributed {
				continue
			}
			suffix := clause[at:]
			if len(suffix) > 240 {
				suffix = suffix[:240]
			}
			for _, deny := range []string{"没有错误", "不是错误", "不矛盾", "无矛盾", "不存在矛盾"} {
				if strings.Contains(suffix, deny) {
					return false
				}
			}
			if regexp.MustCompile(`有误|不正确|是错误|表述错误|存在错误|存在矛盾|与.{0,36}(?:矛盾|不符)|需改为`).MatchString(suffix) {
				return true
			}
		}
	}
	return false
}
