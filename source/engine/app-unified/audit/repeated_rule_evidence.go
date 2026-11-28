package audit

import (
	"bytes"
	"strings"
)

// A quotation without coordinates can restate a group of rules only when
// every possible position in the named file already has the same exact finding.
// Return the whole group in source order; the model did not identify one member.
func (s *unifiedSession) repeatedRuleEvidence(raw ModelFinding, scope []DiscoverySourceSpan) string {
	e := raw.Evidence
	if !isBaseReviewCategory(raw.Category) || raw.Category == "CM-G06" || raw.Category == "CM-G07" ||
		e.File == "" || e.Quote == "" || e.Start != 0 || e.End != 0 || e.StartLine != 0 || e.EndLine != 0 ||
		raw.Reason == "" || raw.Preconditions == "" || raw.Suggestion == "" {
		return ""
	}
	byStart := make(map[int]string)
	for _, f := range s.r.Findings {
		p := f.Evidence
		if f.Origin != "RULE" || f.Kind != "EXACT" || f.Category != raw.Category || p.File != e.File || p.Quote != e.Quote ||
			f.Reason != raw.Reason || f.Preconditions != raw.Preconditions || f.Suggestion != raw.Suggestion {
			continue
		}
		if f.ID != FindingID(f) || byStart[p.Start] != "" || ValidateEvidence(s.source, p) != nil ||
			(scope != nil && !evidenceWithinDiscoveryScope(p, scope)) {
			return ""
		}
		byStart[p.Start] = f.ID
	}
	if len(byStart) < 2 {
		return ""
	}
	quote := []byte(e.Quote)
	for _, file := range s.source.Manifest.Files {
		if file.Path != e.File {
			continue
		}
		ids := make([]string, 0, len(byStart))
		for pos := 0; pos < len(file.Data); {
			offset := bytes.Index(file.Data[pos:], quote)
			if offset < 0 {
				break
			}
			start := pos + offset
			id, ok := byStart[start]
			if !ok {
				return ""
			}
			ids = append(ids, id)
			pos = start + 1 // Include overlapping quotations.
		}
		if len(ids) == len(byStart) {
			return strings.Join(ids, ",")
		}
	}
	return ""
}
