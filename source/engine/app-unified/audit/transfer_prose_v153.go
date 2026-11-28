package audit

import (
	"regexp"
	"strings"
)

func explicitTransferNoWrap(text string) bool {
	return regexp.MustCompile(`(?:不|无|未|没有)(?:发生)?(?:有符号)?(?:算术|整数)?(?:溢出|回绕)`).MatchString(text)
}

func filterLegacyTransferNoWrap(s Snapshot, f Finding, checks []string) []string {
	traces := transfersForFinding(s, f)
	if len(traces) == 0 || !explicitTransferNoWrap(f.Preconditions) {
		return checks
	}
	for _, t := range traces {
		keys := regexp.MustCompile(regexp.QuoteMeta(t.Symbols["sender_key"])+`\s*!=\s*`+regexp.QuoteMeta(t.Symbols["receiver_key"])).MatchString(f.Preconditions) || strings.Contains(f.Preconditions, "不同账户") || strings.Contains(f.Preconditions, "账户不同")
		if !keys {
			return checks
		}
	}
	out := []string{}
	for _, c := range checks {
		if c != "TRANSFER_CONSERVATION_PRECONDITIONS_UNSPECIFIED" {
			out = append(out, c)
		}
	}
	return out
}

// Recognize a narrow explicit prohibition in the SAME clause. This does not
// interpret arbitrary negation, prove advice, or let a prior prohibition hide a
// later affirmative use of the unsafe expression.
func proposedUnsafeTransferBoundLegacy(text, to string) bool {
	expr := regexp.MustCompile(`(?:math\.)?MaxInt\s*-\s*` + to)
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("，。；;\n", r) }) {
		locations := expr.FindAllStringIndex(clause, -1)
		for _, pos := range locations {
			prefix := clause[:pos[0]]
			negated := regexp.MustCompile(`(?:不要|不得|不能|不可|避免)(?:使用|采用|混用|写成|把|将|用)?\s*(?:[\x60"“])?\s*$`).MatchString(prefix)
			if !negated {
				return true
			}
		}
	}
	return false
}
