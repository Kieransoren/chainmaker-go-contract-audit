package audit

import (
	"strings"
	"testing"
)

func integerOrderFixture(t *testing.T, code string) (Snapshot, CandidateRecord) {
	t.Helper()
	_, s := qualityFixture(t, code)
	for _, f := range Scan(s).Findings {
		if f.Category != "CM-G05" {
			continue
		}
		reason, fix := "请检查输入", "检查业务范围"
		p := ReviewDecision{ID: "row", Disposition: "revise", Basis: "来源为输入和递减语句", Patch: &ReviewPatch{Reason: &reason, Suggestion: &fix}}
		return s, CandidateRecord{ID: "row", Original: f, Draft: f, Disposition: "revise", Proposal: &p}
	}
	t.Fatal("no source finding")
	return s, CandidateRecord{}
}

func TestIntegerOrderPublicationReadback(t *testing.T) {
	const code = "package main\nimport n \"strconv\"\nfunc demo(input string) {\n count, _ := n.Atoi(input)\n // explanation\n count--\n _=count\n}\n"
	s, c := integerOrderFixture(t, code)
	proof := integerOrderForPublication(s, c)
	if proof == nil || proof.Decrement.Quote != "count--" || proof.Decrement.StartLine != 6 || ValidateEvidence(s, proof.Decrement) != nil || proof.Proposed.Reason != *c.Proposal.Patch.Reason || proof.Published.Reason != integerDecrementReason {
		t.Fatal("invalid integer order proof")
	}
	for _, tc := range []struct {
		name  string
		edit  func(*Report)
		valid bool
	}{
		{"unchanged", func(*Report) {}, true},
		{"legacy-no-proof", func(r *Report) {
			r.RulesetVersion = legacyDetectionRulesR59
			r.Quality.Candidates[0].IntegerOrder = nil
		}, true},
		{"legacy-injected-proof", func(r *Report) { r.RulesetVersion = legacyDetectionRulesR59 }, false},
		{"missing-proof", func(r *Report) { r.Quality.Candidates[0].IntegerOrder = nil }, false},
		{"changed-order", func(r *Report) { r.Quality.Candidates[0].IntegerOrder.Decrement.Start++ }, false},
		{"changed-source-digest", func(r *Report) { r.Quality.Candidates[0].IntegerOrder.SourceDigest = "other" }, false},
		{"lost-model-prose", func(r *Report) { r.Quality.Candidates[0].IntegerOrder.Proposed.Suggestion = "other" }, false},
		{"changed-public-reason", func(r *Report) { r.Findings[0].Reason = "other" }, false},
		{"changed-public-fix", func(r *Report) { r.Findings[0].Suggestion = "other" }, false},
		{"missing-finding", func(r *Report) { r.Findings = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := c
			stamp := *proof
			record.IntegerOrder = &stamp
			r := Report{RulesetVersion: RuleVersion, Findings: []Finding{record.Original}, Quality: &QualityReport{Candidates: []CandidateRecord{record}}}
			tc.edit(&r)
			if (validateIntegerOrderPublications(s, r) == nil) != tc.valid {
				t.Fatal("wrong readback decision")
			}
		})
	}
}

func TestIntegerOrderPublicationScope(t *testing.T) {
	const decl = "package main\nimport \"strconv\"\nfunc act(text string){v,_:=strconv.Atoi(text); v--; _=v}"
	for _, tc := range []struct {
		name string
		edit func(*CandidateRecord)
	}{
		{"unresolved", func(c *CandidateRecord) { c.Disposition = "unresolved" }},
		{"checked-failure", func(c *CandidateRecord) { c.Checks = []string{"uncertainty"} }},
		{"original-has-other-advice", func(c *CandidateRecord) { c.Original.Suggestion = "untrusted" }},
		{"unchanged-fields", func(c *CandidateRecord) { p := integerDecrementReason; c.Proposal.Patch = &ReviewPatch{Reason: &p} }},
		{"different-id", func(c *CandidateRecord) { c.Proposal.ID = "other" }},
		{"other-evidence", func(c *CandidateRecord) { c.Original.Evidence.Start++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := integerOrderFixture(t, decl)
			tc.edit(&c)
			if integerOrderForPublication(s, c) != nil {
				t.Fatal("unverified binding")
			}
		})
	}
	for _, tc := range []struct{ replace, with string }{
		{"v--;", "v++;"},
		{"v--;", "if v>0 {v--};"},
		{"v--;", "{v:=1; v--};"},
		{"strconv.Atoi(text)", "strconv.Atoi(text,text)"},
		{"strconv.Atoi(text)", "strconv.ParseFloat(text,64)"},
	} {
		s, c := integerOrderFixture(t, strings.Replace(decl, tc.replace, tc.with, 1))
		if integerOrderForPublication(s, c) != nil {
			t.Fatal("different parser, binding or order certified: " + tc.with)
		}
	}
}
