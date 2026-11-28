package audit

import (
	"regexp"
	"strings"
)

var transferAdviceProhibition = regexp.MustCompile(`(?:不要|不得|不能|不可|避免)(?:使用|采用|混用|写成|把|将|用)?\s*(?:[\x60"“])?\s*$`)
var transferAdviceComparison = regexp.MustCompile(`^(?:注意\s*[:：]?\s*)?(?:不是|并非|而非)(?:使用|采用|写成|用)?\s*(?:[\x60"“])?\s*$`)
var transferAdviceDoubleNegative = regexp.MustCompile(`(?:不是|并非|而非|不必|无需|没有)\s*$`)
var transferAdviceClosingOnly = regexp.MustCompile(`^[\s\x60"”）)\]】]*(?:的(?:写法|表达式|形式))?[\s\x60"”）)\]】]*$`)

// This finite grammar applies separately to EACH expression occurrence. It
// recognizes a direct exclusion, never an attributed quote or arbitrary prose.
// An affirmative/ambiguous occurrence anywhere still keeps the guard pending.
func proposedUnsafeTransferBound(text, to string) bool {
	expr := transferAdvicePatterns239.expression(to)
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("，,。；;\n", r) }) {
		for _, pos := range expr.FindAllStringIndex(clause, -1) {
			prefix := strings.TrimSpace(clause[:pos[0]])
			closing := transferAdviceClosingOnly.MatchString(clause[pos[1]:])
			comparison := transferAdviceComparison.MatchString(prefix)
			prohibition := transferAdviceProhibition.FindStringIndex(prefix)
			direct := prohibition != nil && !transferAdviceDoubleNegative.MatchString(strings.TrimSpace(prefix[:prohibition[0]]))
			if !closing || !(comparison || direct) {
				return true
			}
		}
	}
	return false
}
