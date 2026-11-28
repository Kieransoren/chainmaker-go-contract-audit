package audit

const authorityWithdrawalCheck = "AUTHORITY_WITHDRAWAL_REQUIRES_SOURCE_REVIEW"

// A model may dispute the business impact. Preserve a source-bound conflict
// with the declared guard or object until independently resolved.
func hasAuthorityConflict(paths []SecurityPath, finding Finding) bool {
	if finding.Category != "CM-G06" || finding.Origin != "RULE" || finding.ID != FindingID(finding) {
		return false
	}
	for _, path := range paths {
		if path.FindingID != finding.ID || path.Category != finding.Category || path.Entry == "" ||
			path.SDKVersion == "" || path.SDKInterfaceSHA == "" || len(path.Route) == 0 ||
			len(path.Effects) != 1 || path.Effects[0] != finding.Evidence {
			continue
		}
		if path.Status == "DECLARED_GUARD_NOT_ENFORCED" ||
			(path.Status == "DECLARED_OWNER_SCOPE_REVIEW" && len(path.Authorities) != 0) {
			return true
		}
	}
	return false
}

func validAuthorityWithdrawals(r Report) bool {
	for _, c := range r.Quality.Candidates {
		marked := authorityWithdrawalPending(c)
		if !marked && r.EngineDigest != EngineDigest() {
			continue
		}
		proposal := effectiveCandidateDecision244(c)
		if proposal == nil || proposal.Disposition != "withdraw" || !hasAuthorityConflict(r.Quality.SecurityPaths, c.Original) {
			if marked {
				return false
			}
			continue
		}
		if !marked || c.Disposition != "unresolved" {
			return false
		}
		retained := false
		for _, f := range r.Findings {
			if f.ID == c.Original.ID && f.Category == c.Original.Category && f.Evidence == c.Original.Evidence &&
				f.Reason == c.Original.Reason && f.Preconditions == c.Original.Preconditions && f.Suggestion == c.Original.Suggestion {
				retained = true
				break
			}
		}
		if !retained {
			return false
		}
	}
	return true
}

func authorityWithdrawalPending(c CandidateRecord) bool {
	for _, check := range c.Checks {
		if check == authorityWithdrawalCheck {
			return true
		}
	}
	return false
}
