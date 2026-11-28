package audit

import (
	"regexp"
	"strings"
)

const RuntimeSourcePolicy234 = "source-runtime-assumption-scope/1.2"

// Extend finite surface forms, never infer a VM rule from a keyword match.
// The existing canonical os read/source/field binding is still mandatory.
var sandboxFailure234 = regexp.MustCompile("(?:" + sandboxFailure214.String() + ")|(?:" + `(?:沙箱|(?i:sandbox))[ \t]*(?:禁止|拒绝|不允许|阻止)[ \t]*(?:读取|访问)(?:环境变量|环境信息|环境数据|环境)[ \t]*(?:导致|使得|因而|从而)(?:合约)?(?:执行失败|运行失败|报错|抛出异常)` + ")|(?:" + `(?i:sandbox[ \t]+(?:denies|blocks|disallows|forbids)[ \t]+(?:(?:reading|accessing)[ \t]+(?:the[ \t]+)?environment(?:[ \t]+(?:variables?|data))?|access[ \t]+to[ \t]+(?:the[ \t]+)?environment(?:[ \t]+(?:variables?|data))?)[ \t]*(?:,[ \t]*)?(?:and[ \t]+)?(?:causes?|causing|makes?)[ \t]+(?:the[ \t]+)?(?:contract[ \t]+)?(?:execution[ \t]+failure|execution[ \t]+to[ \t]+fail|to[ \t]+fail|failure|an?[ \t]+error))` + ")")
var runtimeEnglishHypothesis234 = regexp.MustCompile(`(?i)(?:\bif|\bassuming|\bonly[ \t]+if)[^.;\n]{0,120}$`)
var runtimeEnglishCriticism234 = regexp.MustCompile(`(?i)^(?:is[ \t]+(?:unsupported|unproved|not[ \t]+supported|not[ \t]+established)|has[ \t]+not[ \t]+been[ \t]+observed)`)
var runtimeEnglishCriticismNegation234 = regexp.MustCompile(`(?i)(?:not[ \t]+true[ \t]+that|cannot[ \t]+say[ \t]+that)[^.;\n]{0,24}$`)
var runtimeEnglishNonassertion234 = regexp.MustCompile(`(?i)(?:do[ \t]+not[ \t]+(?:claim|assert)|cannot[ \t]+(?:infer|prove|assert)|no[ \t]+evidence[ \t]+(?:that|supports))[ \t]+(?:that[ \t]+)?["' \t]*$`)

func sandboxFailurePattern234(s Snapshot) *regexp.Regexp {
	if s.runtimeLanguage234 {
		return sandboxFailure234
	}
	return sandboxFailure214
}
func runtimeTextAsserted234(s Snapshot, category, text string, start, end int) bool {
	if !s.runtimeLanguage234 || category != "CM-G02" {
		return runtimeTextAssertedForSource215(s, text, start, end)
	}
	if start < 0 || start >= end || end > len(text) {
		return false
	}
	prefix := afterBoundary215(text[:start], "。；;\n")
	if runtimeEnglishHypothesis234.MatchString(prefix) || runtimeEnglishNonassertion234.MatchString(prefix) {
		return false
	}
	after := strings.TrimLeft(text[end:], " \t\"”'`")
	if runtimeEnglishCriticism234.MatchString(after) {
		return runtimeEnglishCriticismNegation234.MatchString(prefix)
	}
	return runtimeTextAssertedForSource215(s, text, start, end)
}
func runtimeSourcePolicyFor234(s Snapshot, category, quote string) string {
	if s.runtimeLanguage234 && category == "CM-G02" && !sandboxFailure214.MatchString(quote) {
		return RuntimeSourcePolicy234
	}
	return runtimeSourcePolicyFor215(s)
}
