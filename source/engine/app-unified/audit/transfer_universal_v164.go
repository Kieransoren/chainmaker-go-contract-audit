package audit

import (
	"regexp"
	"strings"
)

// A finite, explicit statement check, not general quantifier/NLP reasoning.
// The rejected input is recomputed from this source; reachable chain state is
// not established. A numerical example or explicitly narrower funds condition
// is left to other checks and review, never certified by this function.
func transferUniversalGuardChecks(s Snapshot, f Finding) []string {
	for _, trace := range transfersForFinding(s, f) {
		r := trace.kernel.evaluate(64, "-200", "40", "-100", false)
		if !r.Parsed || r.Allows || r.RejectedBy != "insufficient_balance" {
			continue
		}
		from, a := regexp.QuoteMeta(trace.Symbols["sender_balance"]), regexp.QuoteMeta(trace.Symbols["amount"])
		falseWords := `\s*(?:对负(?:数|值|金额))?\s*(?:恒不成立|恒为假|总为假|始终为假|永不成立)`
		trueWords := `\s*(?:对负(?:数|值|金额))?\s*(?:恒成立|恒为真|总为真|始终为真)`
		claims := []*regexp.Regexp{
			regexp.MustCompile(from + `\s*<\s*` + a + falseWords),
			regexp.MustCompile(a + `\s*>\s*` + from + falseWords),
			regexp.MustCompile(from + `\s*(?:>=|≥)\s*` + a + trueWords),
			regexp.MustCompile(a + `\s*(?:<=|≤)\s*` + from + trueWords),
		}
		negative := regexp.MustCompile(a + `\s*(?:为负(?:数|值)?|<\s*0)`)
		restricted := regexp.MustCompile(from + `\s*(?:>=|≥)\s*` + a)
		fixedValue := regexp.MustCompile(from + `\s*=\s*-?\d`)
		for _, clause := range strings.FieldsFunc(f.Reason+"；"+f.Preconditions, func(r rune) bool { return strings.ContainsRune("。；;\n", r) }) {
			for _, claim := range claims {
				for _, loc := range claim.FindAllStringIndex(clause, -1) {
					if quotedTransferCounterclaim(clause, loc[0], loc[1]) {
						continue
					}
					prefix := clause[:loc[0]]
					negativeContext := negative.MatchString(prefix) || strings.Contains(strings.ReplaceAll(prefix, "非负金额", ""), "负金额") || strings.Contains(clause[loc[0]:loc[1]], "对负")
					if !negativeContext || restricted.MatchString(prefix) || fixedValue.MatchString(prefix) {
						continue
					}
					prohibited := false
					for _, word := range []string{"不能说", "不要说", "不得说", "不应声称", "并非"} {
						prohibited = prohibited || strings.Contains(prefix, word)
					}
					// A negated criticism denies the correction; it is not a
					// direct prohibition of the enclosed universal assertion.
					_, deniedCriticism := attributedQuotedCriticism222(clause, loc[0], loc[1])
					if !prohibited || deniedCriticism {
						return []string{"TRANSFER_NEGATIVE_AMOUNT_UNIVERSAL_GUARD_CONTRADICTED"}
					}
				}
			}
		}
	}
	return nil
}
