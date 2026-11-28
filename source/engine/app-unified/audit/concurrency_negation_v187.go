package audit

import (
	"regexp"
	"strings"
)

var missingModelSupport187 = regexp.MustCompile(`(?:缺乏|缺少|没有)(?:源码(?:与|和)|证据(?:支持|证明))?$`)

// Occurrence-local finite language. A negated quotation never exempts a later
// positive guarantee; double negatives remain unsupported rather than assumed.
func unsupportedConcurrencyOccurrence187(s Snapshot, text string, start, end int) bool {
	if locallyUnprovedConcurrency204(s, text, start, end) {
		return false
	}
	if attributedBoundsCriticismConfigured(text, start, end, !s.legacySemanticBounds) {
		return false
	}
	before := text[:start]
	negative := []string{"未验证", "尚未验证", "不保证", "未证明", "不能断言", "不应断言", "不得声称", "不能声称", "没有证据", "缺乏证据"}
	for _, word := range negative {
		for _, double := range []string{"不是", "并非", "不能说", "不代表"} {
			if strings.HasSuffix(before, double+word) {
				return true
			}
		}
	}
	if explicitConcurrencyUncertainty(text, start, end) {
		return false
	}
	for _, word := range negative {
		if strings.HasSuffix(before, word) {
			return false
		}
	}
	if loc := missingModelSupport187.FindStringIndex(before); loc != nil {
		stem := before[:loc[0]]
		for _, double := range []string{"不是", "并非", "不", "不能说"} {
			if strings.HasSuffix(stem, double) {
				return true
			}
		}
		return false
	}
	return true
}
