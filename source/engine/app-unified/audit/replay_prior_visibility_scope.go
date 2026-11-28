package audit

import (
	"regexp"
	"strings"
)

const replayVisibilityCode = "BUSINESS_REPLAY_PRIOR_MARKER_VISIBILITY_NOT_NECESSARY"

var replayPriorWriteVisibility = regexp.MustCompile(`(?:采用一致的读视图使|保证|确保)?(?:先前|此前|前次|首次|第一次|前一次)(?:的)?(?:标记)?写入(?:必须|须|应当)?(?:可见|被(?:后续|第二次)(?:读取|观测)到)`)
var replayVisibilityModal = regexp.MustCompile(`(?:必须|一定要|需要|需|须|要求|必要条件是)[ \t]*$`)
var replayVisibilityRequiredList = regexp.MustCompile(`^[ \t]*(?:需满足|必须满足|必要条件)[ \t]*[:：]`)
var replayVisibilityContext = regexp.MustCompile(`(?:假设|若|如果|即使|即便|例如|示例|举例|仅在此例|可选择|可以|无需|不必|不要|不需要|并非|不要求)`)
var replayVisibilityRequiredSuffix = regexp.MustCompile(`^(?:性)?(?:是|为|构成)(?:源码的)?必要(?:条件|前提)`)
var replayVisibilityDeniedSuffix = regexp.MustCompile(`^(?:性)?(?:与否|不是必要|并非必要|不构成必要)`)

// Match a necessity assertion, rather than a permitted read-view assumption.
// The canonical check proves that the first successful marker write and the
// repeated attempt's read name different keys in the same marker namespace.
func replayPriorVisibilityFailure(s Snapshot, c BusinessCheck, text string) *BusinessQualityWitness227 {
	f := c.ReplayConditions
	if f == nil || f.Possible == nil || len(f.Possible.Calls) != 2 || len(text) > 7200 {
		return nil
	}
	first, second := f.Possible.Calls[0], f.Possible.Calls[1]
	if first.WriteKey == "" || second.ReadKey == "" || first.WriteKey == second.ReadKey ||
		first.Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" || second.Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
		return nil
	}
	for _, loc := range replayPriorWriteVisibility.FindAllStringIndex(text, 8) {
		start, end := loc[0], loc[1]
		prefix := afterBoundary215(text[:start], "。；;\n，,")
		sentence := afterBoundary215(text[:start], "。\n")
		suffix := strings.TrimSpace(text[end:])
		quote := text[start:end]
		if !assertedBusinessSpan227(text, start, end) || replayVisibilityContext.MatchString(prefix) || replayVisibilityDeniedSuffix.MatchString(suffix) {
			continue
		}
		if !replayVisibilityModal.MatchString(prefix) && !replayVisibilityRequiredList.MatchString(sentence) &&
			!replayVisibilityRequiredSuffix.MatchString(suffix) && !strings.Contains(quote, "须可见") && !strings.Contains(quote, "应当可见") {
			continue
		}
		return &BusinessQualityWitness227{Policy: replayConditionPolicy, SourceDigest: s.Digest, CheckID: c.ID,
			Field: "preconditions", TextDigest: Hash([]byte(text)), Start: start, End: end, Quote: quote,
			Code: replayVisibilityCode, Evidence: c.Delegation.Evidence,
			Scope: "Separate the repeated call's required empty marker read from optional read-view assumptions. In the bound proof the first marker write and the repeated marker read use different keys. Earlier success matters to the policy example; visibility of its write is not a necessary local source condition. Do not assert ledger observations or executed patches."}
	}
	return nil
}
