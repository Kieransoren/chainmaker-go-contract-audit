package audit

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Ignore only this occurrence of an explicitly attributed old claim. Its local
// correction must agree with the source-bound forwarding helper AND caller.
// A later positive occurrence is checked independently by the caller.
func attributedForwardingCorrection(text string, start, end int, fact WriteErrorForwardFact) bool {
	if start < 0 || end < start || end > len(text) || fact.Helper == "" || fact.Caller == "" {
		return false
	}
	for _, q := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], q[0])
		if open < 0 || start-open > 512 || strings.LastIndex(text[:start], q[1]) > open {
			continue
		}
		close := strings.Index(text[end:], q[1])
		if close < 0 || close > 512 {
			continue
		}
		before := text[:open]
		if !regexp.MustCompile(`(?:原|旧)(?:建议|说明|表述|报告|草稿|suggestion)(?:中)?(?:声称|说|写道)?[：:]?$`).MatchString(before) {
			continue
		}
		after := strings.TrimSpace(text[end+close+len(q[1]):])
		if !regexp.MustCompile(`^[，,]?与(?:源码|代码|事实)不符(?:[：:，,；;。]|——)`).MatchString(after) {
			continue
		}
		clause := strings.FieldsFunc(after, func(r rune) bool { return r == '。' || r == '；' || r == '\n' })
		if len(clause) == 0 || utf8.RuneCountInString(clause[0]) > 384 {
			continue
		}
		local := clause[0]
		helper := regexp.QuoteMeta(fact.Helper)
		forward := helper + `(?:函数)?(?:(?:仅|只是)(?:单次)?(?:return)?(?:转发|返回)|(?:并不|不)(?:检查|处理)(?:该|SDK)?(?:错误)?[，,](?:而)?(?:仅|只是)(?:转发|返回))`
		caller := `(?:实际|真正)?(?:的)?(?:错误)?检查(?:位于|在)(?:调用方)?` + regexp.QuoteMeta(fact.Caller) + `(?:中|的|处|[，,]|$)`
		if regexp.MustCompile(forward).MatchString(local) && regexp.MustCompile(caller).MatchString(local) {
			return true
		}
	}
	return false
}
