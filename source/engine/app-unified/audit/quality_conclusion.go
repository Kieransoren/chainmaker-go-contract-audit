package audit

import "strings"

// This is a conservative contradiction guard, not a natural-language proof.
// Never turn an inconsistent accept into an automatic withdrawal: keep both
// the raw proposal and the finding pending review instead.
func reviewConclusionChecks(f Finding, d ReviewDecision) []string {
	return append(legacyReviewConclusionChecks(f, d), categoryExclusionChecks(f, d)...)
}

func legacyReviewConclusionChecks(f Finding, d ReviewDecision) []string {
	if d.Disposition != "accept" && d.Disposition != "revise" {
		return nil
	}
	for _, text := range []string{f.Reason, d.Basis} {
		compact := strings.ReplaceAll(strings.ReplaceAll(text, " ", ""), "\n", "")
		for _, denial := range []string{"不构成", "不属于", "不存在"} {
			for _, suffix := range []string{f.Category, "账本非确定性", "已确认漏洞", "风险"} {
				if suffix != "" && strings.Contains(compact, denial+suffix) {
					return []string{"REVIEW_CONCLUSION_CONTRADICTS_ACCEPT: explicit no-risk conclusion requires withdrawal or clarification"}
				}
			}
		}
	}
	return nil
}
