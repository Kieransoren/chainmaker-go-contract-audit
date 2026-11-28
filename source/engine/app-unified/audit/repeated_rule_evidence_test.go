package audit

import (
	"strings"
	"testing"
)

func TestRepeatedRuleEvidenceRequiresAllOccurrences(t *testing.T) {
	const quote = "println(42)"
	const source = "package p\nfunc f() {\n\t" + quote + "\n}\nfunc g() {\n\t" + quote + "\n}\n"
	type change func(*unifiedSession, *ModelFinding)
	for _, tt := range []struct {
		name      string
		suffix    string
		change    change
		scoped    bool
		wantGroup bool
	}{
		{name: "all-sites", wantGroup: true},
		{name: "source-order", wantGroup: true, change: func(s *unifiedSession, _ *ModelFinding) {
			s.r.Findings[0], s.r.Findings[1] = s.r.Findings[1], s.r.Findings[0]
		}},
		{name: "unassessed-third-site", suffix: "func third() { " + quote + " }\n"},
		{name: "unassessed-comment", suffix: "// " + quote + "\n"},
		{name: "first-site-only", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings = s.r.Findings[:1] }},
		{name: "only-first-region-in-scope", scoped: true},
		{name: "changed-model-reason", change: func(_ *unifiedSession, m *ModelFinding) { m.Reason += "?" }},
		{name: "different-site-precondition", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[1].Preconditions += "?" }},
		{name: "different-site-advice", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[1].Suggestion += "?" }},
		{name: "empty-advice", change: func(_ *unifiedSession, m *ModelFinding) { m.Suggestion = "" }},
		{name: "incomplete-coordinates", change: func(_ *unifiedSession, m *ModelFinding) { m.Evidence.EndLine = 3 }},
		{name: "other-file", change: func(_ *unifiedSession, m *ModelFinding) { m.Evidence.File = "other.go" }},
		{name: "wrong-lines", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[1].Evidence.StartLine++ }},
		{name: "wrong-id", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[0].ID = "unbound" }},
		{name: "duplicated-location", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings = append(s.r.Findings, s.r.Findings[0]) }},
		{name: "model-origin", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[1].Origin = "LLM" }},
		{name: "provisional-rule", change: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[1].Kind = "HEURISTIC" }},
		{name: "permission-path", change: func(s *unifiedSession, m *ModelFinding) { setRepeatedCategory(s, m, "CM-G06") }},
		{name: "reentry-path", change: func(s *unifiedSession, m *ModelFinding) { setRepeatedCategory(s, m, "CM-G07") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, snap := qualityFixture(t, source+tt.suffix)
			raw := ModelFinding{Category: "CM-G05", Evidence: Evidence{File: "main.go", Quote: quote},
				Reason: "observed", Preconditions: "condition", Suggestion: "fix"}
			s := unifiedSession{source: snap, r: Report{Quality: &QualityReport{}}}
			var ids []string
			for _, start := range []int{strings.Index(source, quote), strings.LastIndex(source, quote)} {
				line := 1 + strings.Count(source[:start], "\n")
				f := Finding{Origin: "RULE", Category: raw.Category, Kind: "EXACT",
					Reason: raw.Reason, Preconditions: raw.Preconditions, Suggestion: raw.Suggestion,
					Evidence: Evidence{File: "main.go", Quote: quote, Start: start, End: start + len(quote), StartLine: line, EndLine: line}}
				f.ID = FindingID(f)
				s.r.Findings = append(s.r.Findings, f)
				ids = append(ids, f.ID)
			}
			if tt.change != nil {
				tt.change(&s, &raw)
			}
			var scope []DiscoverySourceSpan
			if tt.scoped {
				e := s.r.Findings[0].Evidence
				scope = []DiscoverySourceSpan{{File: e.File, Start: e.Start, End: e.End}}
			}
			got := s.repeatedRuleEvidence(raw, scope)
			if tt.wantGroup && got != strings.Join(ids, ",") || !tt.wantGroup && got != "" {
				t.Fatalf("unexpected covered group %q", got)
			}
			before := string(JSON(s.r.Findings))
			s.consumeDiscovery(ModelOutput{Findings: []ModelFinding{raw}}, scope)
			if tt.wantGroup {
				if s.partial || before != string(JSON(s.r.Findings)) || len(s.r.Quality.RejectedModel) != 0 ||
					len(s.r.Diagnostics) != 1 || s.r.Diagnostics[0].Code != "MODEL_RULE_GROUP_RESTATEMENT" ||
					!strings.Contains(s.r.Diagnostics[0].Message, got) {
					t.Fatal("normal discovery changed the checked findings or lost their group identity")
				}
			} else {
				for _, d := range s.r.Diagnostics {
					if d.Code == "MODEL_RULE_GROUP_RESTATEMENT" {
						t.Fatal("uncovered evidence was treated as a confirmed group")
					}
				}
			}
		})
	}
}

func setRepeatedCategory(s *unifiedSession, raw *ModelFinding, category string) {
	raw.Category = category
	for i := range s.r.Findings {
		f := &s.r.Findings[i]
		f.Category = category
		f.ID = FindingID(*f)
	}
}
