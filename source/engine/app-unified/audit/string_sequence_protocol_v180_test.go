package audit

import (
	"strings"
	"testing"
)

func TestV180NativeSchemaAndAllowlistAgreeOnRequiredCases(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	records := []CandidateRecord{{Draft: Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0]}}}
	base := qualityReviewPrompt(false)
	prompt := sequenceReviewPrompt(s, records, base)
	if !strings.Contains(prompt, `"precondition_cases":[`) || !strings.Contains(prompt, "precondition_cases, claims and business_decisions are additionally allowed") || !strings.Contains(prompt, "decision_constraints[].string_sequence") || strings.Contains(prompt, "source_decision_constraints.string_sequence") {
		t.Fatal("schema/input-path conflict", prompt)
	}
	if strings.Count(prompt, `"precondition_cases":[`) != 1 {
		t.Fatal("example duplicated")
	}
}

func TestV180ShallowRequiredListIsBoundAndDoesNotMutateProofs(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0]}
	ids := requiredSequenceCases(s, f)
	if len(ids) != 2 || ids[0] != c.Sequence.Required[0] {
		t.Fatal(ids)
	}
	ids[0] = "edited input map"
	if c.Sequence.Required[0] == ids[0] {
		t.Fatal("proof mutated")
	}
	f.Category = "CM-G04"
	if len(requiredSequenceCases(s, f)) != 0 {
		t.Fatal("other category borrowed cases")
	}
}

func TestV180NonSequenceAndLegacyPromptsRemainByteIdentical(t *testing.T) {
	s, c := sequenceFixture(t, emptyPriorBody)
	base := qualityReviewPrompt(false)
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0]}
	if sequenceReviewPrompt(s, []CandidateRecord{{Draft: Finding{Category: "CM-G01"}}}, base) != base {
		t.Fatal("nonsequence changed")
	}
	s.legacySequenceProtocol = true
	if sequenceReviewPrompt(s, []CandidateRecord{{Draft: f}}, base) != base+stringSequenceReviewContract || len(requiredSequenceCases(s, f)) != 0 {
		t.Fatal("v179 protocol changed")
	}
}
