package audit

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const RuntimeSourcePolicy215 = "source-runtime-assumption-scope/1.1"

// A bounded local evidence-criticism grammar. It does not approve quoted text.
var observationCriticism215 = regexp.MustCompile(`^(?:的)?(?:(?:这一|该)?(?:表述|断言|说法|结论|主张))?(?:(?:缺乏|缺少|没有)(?:(?:部署|运行时|源码|执行)的?)?(?:观测|验证|证据|依据)(?:支持|证据|依据)?|未获(?:得)?(?:部署|运行时)(?:验证|观测|证据)(?:支持)?)`)
var criticismNegationWord215 = regexp.MustCompile(`不能说|不能认为|不能断言|并非|不是`)
var criticismNegationChain215 = regexp.MustCompile(`(?:(?:不能说|不能认为|不能断言|并非|不是)[ \t]*)+$`)
var criticismNegationLocal215 = regexp.MustCompile(`(?:不能说|不能认为|不能断言|并非|不是)[^。；;\n，,]{0,24}$`)

func afterBoundary215(prefix, separators string) string {
	if at := strings.LastIndexAny(prefix, separators); at >= 0 {
		_, size := utf8.DecodeRuneInString(prefix[at:])
		return prefix[at+size:]
	}
	return prefix
}
func criticismNegated215(prefix string) bool {
	prefix = afterBoundary215(prefix, "。；;\n，,")
	if loc := criticismNegationChain215.FindStringIndex(prefix); loc != nil {
		return len(criticismNegationWord215.FindAllStringIndex(prefix[loc[0]:loc[1]], -1))%2 == 1
	}
	return criticismNegationLocal215.MatchString(prefix)
}

func quotePositions215(text, delimiter string) []int {
	out := []int{}
	for at := 0; at < len(text); {
		loc := strings.Index(text[at:], delimiter)
		if loc < 0 {
			break
		}
		loc += at
		slashes := 0
		for i := loc - 1; i >= 0 && text[i] == '\\'; i-- {
			slashes++
		}
		if slashes%2 == 0 {
			out = append(out, loc)
		}
		at = loc + len(delimiter)
	}
	return out
}

func quotedObservationCriticism215(text string, start, end int) (bool, bool) {
	if start < 0 || end < start || end > len(text) {
		return false, false
	}
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}, {"‘", "’"}, {"`", "`"}, {"\"", "\""}, {"'", "'"}} {
		positions := quotePositions215(text[:start], pair[0])
		if len(positions) == 0 {
			continue
		}
		open := positions[len(positions)-1]
		if start-open > 512 {
			continue
		}
		if pair[0] == pair[1] {
			if len(positions)%2 == 0 {
				continue
			}
		} else if strings.LastIndex(text[:start], pair[1]) > open {
			continue
		}
		closing := quotePositions215(text[end:], pair[1])
		if len(closing) == 0 || closing[0] > 512 {
			continue
		}
		close := end + closing[0]
		after := strings.TrimSpace(text[close+len(pair[1]):])
		if !observationCriticism215.MatchString(after) {
			continue
		}
		return true, criticismNegated215(text[:open])
	}
	return false, false
}

func runtimeTextAssertedForSource215(s Snapshot, text string, start, end int) bool {
	if !s.runtimePolarity215 {
		return runtimeTextAsserted214(text, start, end)
	}
	if start < 0 || end < start || end > len(text) {
		return false
	}
	// Preserve214's explicitly hypothetical scope before checking criticism.
	prefix := afterBoundary215(text[:start], "。；;\n")
	if runtimeHypothesis214.MatchString(prefix) {
		return false
	}
	if critic, negated := quotedObservationCriticism215(text, start, end); critic {
		return negated
	}
	// Unquoted local criticism is also distinct from an asserted runtime fact.
	if observationCriticism215.MatchString(strings.TrimLeft(text[end:], " \t")) {
		return criticismNegated215(text[:start])
	}
	return runtimeTextAsserted214(text, start, end)
}
func runtimeSourcePolicyFor215(s Snapshot) string {
	if s.runtimePolarity215 {
		return RuntimeSourcePolicy215
	}
	return RuntimeSourcePolicy214
}
