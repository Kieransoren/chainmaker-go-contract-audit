package audit

// Only exact references that were present in this request can be normalized.
// Unknown, ambiguous and duplicate targets fail atomically; no order/name guess.
type ReviewReferenceBinding struct {
	Actor        string `json:"actor"`
	Policy       string `json:"policy"`
	Stage        string `json:"stage"`
	SourceDigest string `json:"source_digest"`
	ModelID      string `json:"original_model_id"`
	CandidateID  string `json:"candidate_id"`
	Namespace    string `json:"input_namespace"`
}

func resolveReviewReferences(s Snapshot, records []CandidateRecord, out ReviewOutput, stage string) (ReviewOutput, map[string]ReviewReferenceBinding) {
	if s.legacyHostValidation || len(out.Decisions) != len(records) {
		return out, nil
	}
	canonical := map[string]bool{}
	aliases := map[string][]string{}
	for _, c := range records {
		if c.ID == "" || canonical[c.ID] {
			return out, nil
		}
		canonical[c.ID] = true
		// This is exactly the finding object supplied by reviewStage/repairReview.
		if c.Draft.ID != "" {
			aliases[c.Draft.ID] = append(aliases[c.Draft.ID], c.ID)
		}
	}
	next := out
	next.Decisions = append([]ReviewDecision{}, out.Decisions...)
	bindings := map[string]ReviewReferenceBinding{}
	seen := map[string]bool{}
	for i, d := range out.Decisions {
		id := d.ID
		if !canonical[id] {
			matches := aliases[id]
			if len(matches) != 1 {
				return out, nil
			}
			id = matches[0]
			bindings[id] = ReviewReferenceBinding{Actor: "HOST_SCOPED_REFERENCE_BINDER", Policy: "exact-current-input-finding-reference/1.0", Stage: stage, SourceDigest: s.Digest, ModelID: d.ID, CandidateID: id, Namespace: "input.candidates.finding.finding_id"}
		}
		if seen[id] {
			return out, nil
		}
		seen[id] = true
		next.Decisions[i].ID = id
	}
	if len(bindings) == 0 {
		return out, nil
	}
	return next, bindings
}
