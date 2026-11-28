package audit

import (
	"regexp"
	"strings"
)

const ledgerEffectNotObserved = "SOURCE_LEDGER_EFFECT_NOT_OBSERVED"

// Match explicit outcomes, not an ordinary reference to a write SDK or a
// requested change. Source analysis cannot observe any of these outcomes.
var ledgerOutcomeClaim = regexp.MustCompile(`(?:已(?:经|实际)?|实际|成功|真正)(?:完成)?(?:写入(?:到)?账本|落账|上链|提交到账本|持久化)|(?:落账|上链|持久化|链上提交)(?:已)?成功|(?:被接受|得到接受)(?:并|后)(?:被)?持久化|写入(?:到)?账本|[Aa]lready committed to the ledger`)

// Limit the colloquial final storage claim to a proven numeric write route.
var unsignedFinalStorageClaim = regexp.MustCompile(`最终(?:存储|持久化)`)

var scopedLedgerOutcomePrefix = regexp.MustCompile(`(?:尝试|拟|请求|可能|或许|未必|不一定|假定|假设|仅(?:说明|表明|证明|表示|能证明)|不能(?:证明|推断|断言|确认)|无法(?:证明|推断|确认)|尚未(?:证实|验证|观察到)|未(?:证实|验证|观察到)|不(?:能|代表|等同于)|用于|旨在)[^。；;\n，,]{0,26}$`)

// In a clause such as 实际落账须另外核验, the outcome is the subject of
// the verification requirement. A prior completion marker is still a claim.
var ledgerVerificationRequirement = regexp.MustCompile(`^(?:(?:须|需|仍须|仍需)(?:另外|另行|单独)?|另外|另行|单独)(?:核验|验证)`)
var negatedLedgerNecessity = regexp.MustCompile(`^(?:并非|并不意味着|不代表)(?:需要|必须)?[^。；;，,
]{0,36}(?:才会|才能)$`)

func ledgerEffectProseFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}}
	var failures []RepairFieldFailure
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		matches := ledgerOutcomeClaim.FindAllStringIndex(field.text, 16)
		if f.Category == "CM-G05" && field.name == "reason" {
			if match := unsignedFinalStorageClaim.FindStringIndex(field.text); match != nil && unsignedRouteForFinding(s, f) != nil {
				matches = append(matches, match)
			}
		}
		for _, match := range matches {
			start, end := match[0], match[1]
			prefix := afterBoundary215(field.text[:start], "。；;\n，,")
			after := strings.TrimLeft(field.text[end:], " \t”」`\"")
			claim := field.text[start:end]
			if strings.HasPrefix(claim, "实际") && ledgerVerificationRequirement.MatchString(after) {
				continue
			}
			if (claim == "写入账本" || claim == "写入到账本") && strings.HasPrefix(after, "的") {
				continue
			}
			if negatedLedgerNecessity.MatchString(strings.TrimSpace(prefix)) {
				continue
			}
			if strings.HasPrefix(after, "前") || strings.HasPrefix(after, "之前") || strings.HasPrefix(after, "以前") ||
				immediateNegation207(prefix) || scopedLedgerOutcomePrefix.MatchString(prefix) ||
				!sourceConditionOccurrence218(field.text, start, end) || !runtimeTextAssertedForSource215(s, field.text, start, end) {
				continue
			}
			failures = append(failures, RepairFieldFailure{Field: field.name, Check: ledgerEffectNotObserved, Text: field.text})
			break
		}
	}
	return failures
}
