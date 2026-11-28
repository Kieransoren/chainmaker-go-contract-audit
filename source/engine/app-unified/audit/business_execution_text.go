package audit

import (
	"regexp"
	"strings"
)

// Only a complete, narrow negative attribution clause is admitted. Unrecognized
// wording remains a diagnostic; a negation elsewhere cannot license a claim.
var businessExecutionDenial = regexp.MustCompile(`^[ \t]*(?:(?:目前|当前|本报告|这里|此处)[ \t]*)?(?:(?:也|并|且)[ \t]*)?(?:(?:建议|请)[ \t]*)?(?:不|未|不能|不得|不应|不会|不要)(?:声称|宣称|断言)[ \t]*$`)

func businessExecutionAssertion(text, claim string) bool {
	offset := 0
	for offset <= len(text) {
		i := strings.Index(text[offset:], claim)
		if i < 0 {
			return false
		}
		start := offset + i
		prefix := afterBoundary215(text[:start], "。；;\n，,！？!?")
		if !businessExecutionDenial.MatchString(prefix) {
			return true
		}
		offset = start + len(claim)
	}
	return false
}
