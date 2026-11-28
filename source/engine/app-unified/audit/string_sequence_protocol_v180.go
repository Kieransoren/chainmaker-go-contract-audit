package audit

import "strings"

func requiredSequenceCases(s Snapshot, f Finding) []string {
	if s.legacySequenceProtocol {
		return nil
	}
	if c := boundStringSequence(s, f); c != nil {
		return append([]string{}, c.Sequence.Required...)
	}
	return nil
}

func sequenceReviewPrompt(s Snapshot, records []CandidateRecord, base string) string {
	eligible := false
	for _, c := range records {
		eligible = eligible || boundStringSequence(s, c.Draft) != nil
	}
	if !eligible {
		return base
	}
	if s.legacySequenceProtocol {
		return base + stringSequenceReviewContract
	}
	// The native example and its allowlist must agree with the required field.
	// Merely appending an exception left the old "no other fields" ambiguous.
	base = strings.Replace(base, `"claims":[]`, `"precondition_cases":["first required case ID","second required case ID"],"claims":[]`, 1)
	base = strings.Replace(base, "claims and business_decisions are additionally allowed as specified below; no other fields.", "precondition_cases, claims and business_decisions are additionally allowed as specified below; no other fields.", 1)
	return base + nativeSequenceReviewContract
}

const nativeSequenceReviewContract = ` SOURCE CONDITION PROTOCOL: each candidate with required_precondition_cases MUST return precondition_cases copying that exact two-ID list for accept/revise. Do not use the example placeholders. The full records are in this candidate's decision_constraints[].string_sequence, not in another candidate. Other candidates omit precondition_cases or use []. Optional additional IDs must come from this same supplied string_sequence. The host verifies the case IDs and renders final conditional preconditions; your exact proposed text stays in original_model_preconditions with HOST provenance. No preconditions paraphrase patch is needed solely for these records. Correct reason, suggestion and basis when actually wrong; a missing explicit prose mention is not necessarily missing code behavior. All original claims, SDK error handling, source/evidence checks and human-review gates remain mandatory. Source calculations do not prove actual execution, deployment concurrency, ledger commit or tested fixes. `
