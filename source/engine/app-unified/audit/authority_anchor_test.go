package audit

import (
	"strings"
	"testing"
)

func TestAuthorityDiscoveryNeedsImplementationEvidence(t *testing.T) {
	source := "package p\ntype Ledger struct{}\nfunc (l *Ledger) Dispatch(id string) {\n\tstore(id)\n}\nfunc store(id string) {\n\tprint(id)\n}\nfunc inline(id string) { print(id) }\n"
	for _, tc := range []struct {
		name, quote, category string
		pending               bool
	}{
		{"method declaration", "func (l *Ledger) Dispatch(id string) {", "CM-G06", true},
		{"helper declaration", "func store(id string) {", "CM-G06", true},
		{"partial signature", "store(id string)", "CM-G06", true},
		{"same line implementation", "func inline(id string) { print(id) }", "CM-G06", false},
		{"evidence includes checked operation", "func store(id string) {\n\tprint(id)", "CM-G06", false},
		{"ordinary delegated operation", "store(id)", "CM-G06", false},
		{"other category", "func store(id string) {", "CM-G03", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, snapshot := qualityFixture(t, source)
			pos := strings.Index(source, tc.quote)
			if pos < 0 {
				t.Fatal("missing test anchor")
			}
			line := strings.Count(source[:pos], "\n") + 1
			ev := Evidence{"main.go", pos, pos + len(tc.quote), line, line + strings.Count(tc.quote, "\n"), tc.quote}
			raw := ModelFinding{Category: tc.category, Evidence: ev, Reason: "Review the stated authorization.", Preconditions: "The declared policy applies.", Suggestion: "Check the requested record."}
			session := unifiedSession{source: snapshot, r: Report{Quality: &QualityReport{}}}
			session.consumeDiscovery(ModelOutput{Findings: []ModelFinding{raw}}, nil)
			if tc.pending {
				if !session.partial || len(session.r.Findings) != 0 || len(session.r.Quality.RejectedModel) != 1 || session.r.Quality.RejectedModel[0] != raw || len(session.r.Diagnostics) != 1 || session.r.Diagnostics[0].Code != "AUTHORITY_IMPLEMENTATION_EVIDENCE_REQUIRED" {
					t.Fatalf("signature alone entered findings or lost the pending proposal: findings=%d diagnostics=%v", len(session.r.Findings), session.r.Diagnostics)
				}
			} else if len(session.r.Findings) != 1 || session.partial || len(session.r.Quality.RejectedModel) != 0 {
				t.Fatalf("implementation or independent category removed: %+v", session.r.Diagnostics)
			}
		})
	}
}
