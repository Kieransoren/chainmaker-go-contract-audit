package audit

import (
	"regexp"
	"strings"
)

func transferRejectsNegative(t TransferTrace) bool {
	for _, g := range t.kernel.guards {
		if g.kind == "amount_below" && g.value >= 0 {
			return true
		}
	}
	return false
}

// Remove only an explicit denial supported by this closed source kernel. Keep
// later affirmative clauses; a linguistic denial alone is never source proof.
func transferRiskNarrative(t TransferTrace, text string) string {
	if !transferRejectsNegative(t) {
		return text
	}
	denial := regexp.MustCompile(`负金额分支.{0,90}被.{0,30}拒绝.{0,25}(?:不构成反向|不存在反向|不会反向)`)
	kept := []string{}
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("。；;\n", r) }) {
		if !denial.MatchString(clause) {
			kept = append(kept, clause)
		}
	}
	return strings.Join(kept, "；")
}

func hasNegativeTransferNarrative(text string) bool {
	t := strings.ReplaceAll(text, "非负", "")
	t = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(t), "nonnegative", ""), "non-negative", "")
	return strings.Contains(t, "负") || strings.Contains(t, "negative")
}

// Finite obligations for explicit source-guard claims and one-operation-only
// no-wrap conditions. This does not approve arbitrary prose or business policy.
func transferScopedTextChecks(s Snapshot, f Finding) []string {
	out := []string{}
	for _, t := range transfersForFinding(s, f) {
		if !transferRejectsNegative(t) && regexp.MustCompile(`已通过(?:非负|非负金额|非负数)(?:校验|检查)`).MatchString(f.Reason+"；"+f.Preconditions) {
			out = append(out, "TRANSFER_SIGN_GUARD_NOT_IN_SOURCE")
		}
		reason := transferRiskNarrative(t, f.Reason)
		if !hasNegativeTransferNarrative(reason) || !(strings.Contains(reason, "反向") || strings.Contains(reason, "反转")) {
			continue
		}
		v := t.Symbols
		noWrap := `\s*(?:均)?\s*不发生(?:有符号(?:整数)?(?:算术)?)?回绕`
		from := regexp.QuoteMeta(v["sender_balance"]) + `\s*-\s*` + regexp.QuoteMeta(v["amount"])
		to := regexp.QuoteMeta(v["receiver_balance"]) + `\s*\+\s*` + regexp.QuoteMeta(v["amount"])
		hasFrom := regexp.MustCompile(from + noWrap).MatchString(f.Preconditions)
		hasTo := regexp.MustCompile(to + noWrap).MatchString(f.Preconditions)
		// A generic all-arithmetic condition or a joint “both” clause is wider
		// than a condition qualified by just one explicit source expression.
		generic := regexp.MustCompile(`(?:本次有符号整数运算不发生回绕|无有符号算术回绕|均不发生(?:有符号(?:整数)?)?回绕)`)
		if hasFrom != hasTo && !generic.MatchString(f.Preconditions) {
			out = append(out, "TRANSFER_BOTH_OPERATIONS_NOWRAP_UNSPECIFIED")
		}
	}
	return out
}
