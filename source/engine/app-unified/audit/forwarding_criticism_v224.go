package audit

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const ForwardingCriticismPolicy224 = "source-bound-forwarding-correction/1.0"

// Only the particular quoted old assertion is excluded. Actual helper/caller
// evidence is revalidated, and every later positive occurrence is still checked.
func sourceForwardingCriticism224(s Snapshot, text string, start, end int, fact WriteErrorForwardFact) bool {
	if !s.forwardingCriticism224 || !s.sdkPaths222 || start < 0 || end < start || end > len(text) ||
		fact.SourceDigest != s.Digest || fact.Helper == "" || fact.Caller == "" || fact.Operation == "" ||
		ValidateEvidence(s, fact.HelperReturn) != nil || ValidateEvidence(s, fact.CallerCheck) != nil {
		return false
	}
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], pair[0])
		if open < 0 || start-open > 512 || strings.LastIndex(text[:start], pair[1]) > open {
			continue
		}
		closing := strings.Index(text[open+len(pair[0]):], pair[1])
		if closing < 0 {
			continue
		}
		close := open + len(pair[0]) + closing
		if close < end || close-end > 512 || strings.ContainsAny(text[open+len(pair[0]):close], "。；;\n") {
			continue
		}
		prefix := afterBoundary215(text[:open], "。；;\n，,")
		attribution := correctionAttribution222.FindStringIndex(prefix)
		if attribution == nil || len(prefix)-attribution[0] > 128 ||
			rejectedListOuterDenial223.MatchString(prefix[:attribution[0]]) {
			continue
		}
		after := strings.TrimSpace(text[close+len(pair[1]):])
		if utf8.RuneCountInString(after) > 512 {
			continue
		}
		caller := regexp.QuoteMeta(fact.Caller)
		// Immediate correction explicitly names the actual checking caller.
		immediate := regexp.MustCompile(`^(?:的)?(?:定位|检查位置)(?:有误|不准确|不正确)[，,](?:需|须|应)修正为保留调用方` + caller + `的检查(?:[。；;，,]|$)`)
		if immediate.MatchString(after) {
			return true
		}
		// A longer explanation must additionally quote the exact checking
		// statement from the source, not merely a similarly named helper.
		helper := regexp.QuoteMeta(fact.Helper)
		delayed := regexp.MustCompile(`^[，,](?:但|而)(?:write_error_forwarding显示|源码显示)?` + helper + `(?:只是|仅|只)(?:单条|单次)?return(?:转发|返回)(?:SDK|` + regexp.QuoteMeta(fact.Operation) + `)?错误[、，,]内部(?:并)?不检查[，,](?:真正|实际)(?:的)?检查在调用方` + caller + `的`)
		if !delayed.MatchString(after) {
			continue
		}
		local := strings.SplitN(after, "。", 2)[0]
		compact := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "`", "")
		if strings.Contains(compact.Replace(local), compact.Replace(fact.CallerCheck.Quote)) {
			return true
		}
	}
	return false
}
