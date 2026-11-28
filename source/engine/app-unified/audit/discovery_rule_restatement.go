package audit

import "bytes"

// A model that repeats a checked rule's source and text does not add a second
// finding. Only the original rule and its review remain in the report.
func (s *unifiedSession) discoveryRuleRestatement(raw ModelFinding, scope []DiscoverySourceSpan) string {
	security := raw.Category == "CM-G06" || raw.Category == "CM-G07"
	if !security && !isBaseReviewCategory(raw.Category) {
		return ""
	}
	var matched string
	for _, f := range s.r.Findings {
		if f.ID == "" || f.Origin != "RULE" || f.Category != raw.Category || raw.Evidence.File != f.Evidence.File ||
			raw.Evidence.Quote != f.Evidence.Quote || raw.Reason == "" || (raw.Reason != f.Reason && raw.Reason != f.Title) ||
			raw.Preconditions == "" || raw.Preconditions != f.Preconditions || raw.Suggestion == "" || raw.Suggestion != f.Suggestion {
			continue
		}
		if scope != nil && !evidenceWithinDiscoveryScope(f.Evidence, scope) {
			continue
		}
		if (security && !s.isRulePathEffect(f)) || (!security && (f.Kind != "EXACT" || raw.Reason != f.Reason)) || ValidateEvidence(s.source, f.Evidence) != nil ||
			!ruleRestatementAnchor(s.source, raw.Evidence, f.Evidence) {
			continue
		}
		if matched != "" {
			return ""
		}
		matched = f.ID
	}
	return matched
}

func (s *unifiedSession) isRulePathEffect(f Finding) bool {
	for _, path := range s.r.Quality.SecurityPaths {
		if path.FindingID != f.ID || path.Category != f.Category {
			continue
		}
		for _, effect := range path.Effects {
			if effect == f.Evidence {
				return true
			}
		}
	}
	return false
}

func ruleRestatementAnchor(s Snapshot, offered, rule Evidence) bool {
	if offered == rule {
		return true
	}
	// A proposal with coordinates must match the checked effect exactly.
	if offered.Start != 0 || offered.End != 0 || offered.StartLine != 0 || offered.EndLine != 0 {
		return false
	}
	quote := []byte(offered.Quote)
	for _, file := range s.Manifest.Files {
		if file.Path == rule.File {
			// Checking from Start+1 also detects overlapping occurrences.
			return bytes.Index(file.Data, quote) == rule.Start && bytes.Index(file.Data[rule.Start+1:], quote) == -1
		}
	}
	return false
}
