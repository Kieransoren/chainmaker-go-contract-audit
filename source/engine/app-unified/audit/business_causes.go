package audit

import "strings"

// Causes are host-derived facts in a bounded source subset, not private labels.
// A matching repair action proves declared alignment only, never a full patch.
type ReplayCause struct {
	ID       string    `json:"cause_id"`
	Code     string    `json:"code"`
	Fact     string    `json:"fact"`
	Repair   string    `json:"required_repair_action"`
	Evidence *Evidence `json:"evidence"`
}

func replayCause(s Snapshot, c BusinessCheck, code, fact, repair string, evidence *Evidence) ReplayCause {
	version := ReplayToolVersion
	if c.ToolVersion == replayDelegationVersion || c.ToolVersion == nestedReplayVersion || c.ToolVersion == receiverReplayVersionR01 {
		version = c.ToolVersion
	} else if s.replayMethods235 && c.ToolVersion == ReplayMethodsVersion235 {
		version = ReplayMethodsVersion235
	} else if s.replayCoverage226 && c.ToolVersion == ReplayCoverageVersion226 {
		version = ReplayCoverageVersion226
	}
	id := "rc_" + Hash([]byte(version + "\x00" + s.Digest + "\x00" + c.ID + "\x00" + code + "\x00" + string(JSON(evidence))))[:32]
	return ReplayCause{id, code, fact, repair, evidence}
}

func exactStringSet(actual []string, expected map[string]bool) bool {
	if len(actual) != len(expected) {
		return false
	}
	seen := map[string]bool{}
	for _, item := range actual {
		if !expected[item] || seen[item] {
			return false
		}
		seen[item] = true
	}
	return true
}

func replayDecisionChecks(c BusinessCheck, d BusinessDecision) []string {
	if d.Disposition == "unresolved" {
		return nil
	}
	causes, repairs := map[string]bool{}, map[string]bool{}
	for _, cause := range c.Causes {
		causes[cause.ID] = true
		repairs[cause.Repair] = true
	}
	checks := []string{}
	if !exactStringSet(d.CauseIDs, causes) {
		checks = append(checks, "BUSINESS_CAUSE_BINDING_MISMATCH")
	}
	if !exactStringSet(d.RepairActions, repairs) {
		checks = append(checks, "BUSINESS_REPAIR_ALIGNMENT_MISMATCH")
	}
	for _, cause := range c.Causes {
		if cause.Code != "EMPTY_MARKER_WRITE" && cause.Code != emptyMarkerInputCause226 && cause.Code != nestedMarkerInputCause {
			continue
		}
		basis, suggestion := strings.ToLower(d.Basis), strings.ToLower(d.Suggestion)
		// Conservative wording obligations for this cause; not universal NLP.
		if !(strings.Contains(basis, "空") || strings.Contains(basis, "empty")) || !(strings.Contains(basis, "标记") || strings.Contains(basis, "marker")) {
			checks = append(checks, "EMPTY_MARKER_CAUSE_NOT_EXPLAINED")
		}
		if !(strings.Contains(suggestion, "非空") || strings.Contains(suggestion, "nonempty") || strings.Contains(suggestion, "non-empty")) {
			checks = append(checks, "NONEMPTY_MARKER_REPAIR_NOT_EXPLAINED")
		}
		if assertsGetStateVisibilityCause(basis) {
			checks = append(checks, "UNSUPPORTED_GETSTATE_COMMIT_EXPLANATION")
		}
	}
	return checks
}

func assertsGetStateVisibilityCause(text string) bool {
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return r == '。' || r == '；' || r == ';' || r == '\n' }) {
		at := strings.Index(clause, "getstate")
		if at < 0 || !strings.Contains(clause, "当前状态") || !strings.Contains(clause, "已提交") {
			continue
		}
		prefix := []rune(clause[:at])
		if len(prefix) > 12 {
			prefix = prefix[len(prefix)-12:]
		}
		negative := string(prefix)
		if strings.Contains(negative, "而非") || strings.Contains(negative, "并非") || strings.Contains(negative, "不是") {
			continue
		}
		return true
	}
	return false
}
