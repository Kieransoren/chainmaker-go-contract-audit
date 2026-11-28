package audit

import (
	"regexp"
	"strings"
)

// Criticism only removes the assertion attributed to an earlier answer. It
// neither proves the criticism itself nor approves the surrounding paragraph.
var correctionAttribution222 = regexp.MustCompile(`(?:原[ \t]*(?:reason|preconditions|suggestion|basis|建议|解释|结论|说法|表述|报告|草稿|文)|先前说法)[ \t]*(?:中|称|提到|声称|写道|的)?[ \t]*(?:[:：][ \t]*)?$`)
var correctionSuffix222 = regexp.MustCompile(`^(?:的)?(?:(?:这一|该)?(?:表述|断言|说法|结论|主张))?(?:不准确|不正确|不成立|不符合源码|有误|是错误的?|超出了?源码(?:可证)?范围|在[^。；;\n，,：:]{1,80}(?:回绕分支|分支|条件下|时)不成立)[ \t]*(?:[，,。；;：:\n]|$)`)

func attributedQuotedCriticism222(text string, start, end int) (critic, negated bool) {
	if start < 0 || end < start || end > len(text) {
		return false, false
	}
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}, {"‘", "’"}, {"`", "`"}, {"\"", "\""}, {"'", "'"}} {
		positions := quotePositions215(text[:start], pair[0])
		if len(positions) == 0 || pair[0] == pair[1] && len(positions)%2 == 0 {
			continue
		}
		open := positions[len(positions)-1]
		if start-open > 512 || pair[0] != pair[1] && strings.LastIndex(text[:start], pair[1]) > open {
			continue
		}
		content := open + len(pair[0])
		closing := quotePositions215(text[content:], pair[1])
		if len(closing) == 0 {
			continue
		}
		close := content + closing[0]
		if close < end || close-end > 512 || strings.ContainsAny(text[content:close], "。；;\n") {
			continue
		}
		prefix := afterBoundary215(text[:open], "。；;\n，,")
		attribution := correctionAttribution222.FindStringIndex(prefix)
		if attribution == nil || len(prefix)-attribution[0] > 128 {
			continue
		}
		suffix := strings.TrimSpace(text[close+len(pair[1]):])
		if !correctionSuffix222.MatchString(suffix) {
			continue
		}
		// Count a contiguous negation chain before the attribution, rather than
		// searching the entire field. Earlier criticism cannot hide later claims.
		return true, criticismNegated215(strings.TrimSpace(prefix[:attribution[0]]))
	}
	return false, false
}
