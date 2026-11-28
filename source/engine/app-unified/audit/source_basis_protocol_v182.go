package audit

func sourceFocusedReviewPrompt(s Snapshot, records []CandidateRecord, base string) string {
	base = responsePayloadPrompt(s, base)
	if s.legacySourceFocusedBasis || s.legacyReviewBounds || s.legacyDomainReview {
		return base
	}
	for _, c := range records {
		if len(writeErrorForwardFacts(s, c.Draft)) > 0 {
			return base + sourceFocusedBasisContract
		}
	}
	return base
}

const sourceFocusedBasisContract = ` SOURCE-FOCUSED BASIS: Explain current source facts and the actual caller-side error check directly. When correcting advice, supply the corrected field and state the supported behavior; do not quote/repeat a prior incorrect claim or narrate the editing process in basis. Original proposals are already preserved in the report. Keep every required field, claim, case ID and SDK error-handling obligation. Return unresolved when the source does not support a decision. This changes writing guidance, never source validation or approval. `
