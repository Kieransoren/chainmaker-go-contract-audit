package audit

import (
	"strings"
	"testing"
)

func TestDiscoveryRuleRestatementKeepsOriginalEvidenceAndReview(t *testing.T) {
	const quote = `println("状态")`
	const code = "package p\nfunc f() {\n\t" + quote + "\n}\n"
	for _, test := range []struct {
		name       string
		edit       func(*unifiedSession, *ModelFinding)
		scope      func(Finding) []DiscoverySourceSpan
		duplicate  bool
		newProse   bool
		located    bool
		secondSite bool
	}{
		{name: "callee-effect-and-title", duplicate: true},
		{name: "already-bound-effect-with-repeated-quote", duplicate: true, located: true, secondSite: true},
		{name: "reentry-restatement", duplicate: true, edit: func(s *unifiedSession, raw *ModelFinding) {
			raw.Category, s.r.Findings[0].Category, s.r.Quality.SecurityPaths[0].Category = "CM-G07", "CM-G07", "CM-G07"
		}},
		{name: "changed-reason", edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Reason += "另外一项影响" }},
		{name: "changed-preconditions", edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Preconditions += "其他条件" }},
		{name: "changed-advice", edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Suggestion += "其他建议" }},
		{name: "new-prose-with-valid-anchor-stays-reviewable", located: true, newProse: true,
			edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Reason += "另外一项影响" }},
		{name: "different-declared-path", edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Evidence.File = "other.go" }},
		{name: "partially-supplied-coordinates", edit: func(_ *unifiedSession, raw *ModelFinding) { raw.Evidence.End = 1 }},
		{name: "ambiguous-unlocated-quote", secondSite: true},
		{name: "rule-without-structured-effect", edit: func(s *unifiedSession, _ *ModelFinding) { s.r.Quality.SecurityPaths[0].Effects = nil }},
		{name: "existing-model-finding", edit: func(s *unifiedSession, _ *ModelFinding) { s.r.Findings[0].Origin = "LLM" }},
		{name: "legacy-discovery", edit: func(s *unifiedSession, _ *ModelFinding) { s.q.DisableDiscoveryEvidenceBindingForEvaluation = true }},
		{name: "outside-primary-scope", scope: func(f Finding) []DiscoverySourceSpan {
			return []DiscoverySourceSpan{{File: f.Evidence.File, Start: f.Evidence.Start - 2, End: f.Evidence.Start}}
		}},
		{name: "within-primary-scope", duplicate: true, scope: func(f Finding) []DiscoverySourceSpan {
			return []DiscoverySourceSpan{{File: f.Evidence.File, Start: f.Evidence.Start, End: f.Evidence.End}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := code
			if test.secondSite {
				input += "func g() {\n\t" + quote + "\n}\n"
			}
			_, snapshot := qualityFixture(t, input)
			start := strings.Index(input, quote)
			e := Evidence{File: "main.go", Start: start, End: start + len(quote), StartLine: 3, EndLine: 3, Quote: quote}
			f := Finding{ID: "rule-id", Category: "CM-G06", Origin: "RULE", Title: "规则标题", Evidence: e,
				Reason: "规则解释", Preconditions: "前提", Suggestion: "建议", Review: "UNREVIEWED"}
			s := unifiedSession{source: snapshot, r: Report{Findings: []Finding{f}, Quality: &QualityReport{
				SecurityPaths: []SecurityPath{{FindingID: f.ID, Category: f.Category, Effects: []Evidence{e}}},
			}}}
			raw := ModelFinding{Category: f.Category, Evidence: Evidence{File: e.File, Quote: e.Quote},
				Reason: f.Title, Preconditions: f.Preconditions, Suggestion: f.Suggestion}
			if test.located {
				raw.Evidence = e
			}
			if test.edit != nil {
				test.edit(&s, &raw)
			}
			var scope []DiscoverySourceSpan
			if test.scope != nil {
				scope = test.scope(f)
			}
			original := string(JSON(s.r.Findings))
			s.consumeDiscovery(ModelOutput{Findings: []ModelFinding{raw}}, scope)
			if test.newProse {
				explanation := s.r.Findings[0].ModelExplanation
				if len(s.r.Diagnostics) != 0 || s.partial || explanation == nil || explanation.Reason != raw.Reason {
					t.Fatal("source-bound new prose did not continue to candidate review")
				}
				return
			}
			if len(s.r.Diagnostics) != 1 || string(JSON(s.r.Findings)) != original {
				t.Fatal("unexpected discovery classification or finding mutation")
			}
			if test.duplicate {
				if s.r.Diagnostics[0].Code != "MODEL_RULE_RESTATEMENT" || s.partial || len(s.r.Quality.RejectedModel) != 0 {
					t.Fatal("an exact restatement should only produce the redundant-record diagnostic")
				}
			} else if s.r.Diagnostics[0].Code == "MODEL_RULE_RESTATEMENT" || len(s.r.Quality.RejectedModel) != 1 {
				t.Fatal("an invalid or distinct candidate bypassed the original gate")
			}
		})
	}
}
