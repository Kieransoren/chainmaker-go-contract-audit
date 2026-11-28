package presentation

import (
	"byns/audit/audit"
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const historyHeading = "## 未通过门禁的模型文字 · 诊断历史"

func boundFinding(id string) audit.Finding {
	return audit.Finding{ID: id, Category: "CM-G05", Origin: "LLM", Evidence: audit.Evidence{File: "core.go", StartLine: 1, EndLine: 1, End: 1, Quote: "x"}, Reason: "unsafe reason", Suggestion: "unsafe suggestion"}
}

func activeText(s string) string { return strings.Split(s, historyHeading)[0] }
func observedReport(t *testing.T, id string) audit.Report {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("testdata", id+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var r audit.Report
	if e = json.Unmarshal(raw, &r); e != nil {
		t.Fatal(e)
	}
	return r
}
func TestR09ActualSafeMarkerProposalIsHistoryNotAdvice(t *testing.T) {
	r := observedReport(t, "db3d7b9f1d5e")
	before := audit.JSON(r)
	bad := r.Quality.BusinessChecks[0].Proposal.Basis
	body := Render(r, audit.Hash(before))
	active := activeText(body)
	if strings.Contains(active, bad) || !strings.Contains(body, historyHeading) || !strings.Contains(body, "<details>") || !strings.Contains(body, "空字段名") {
		t.Fatal("rejected text not isolated")
	}
	if !strings.Contains(active, "GUARD_AND_MARKER_PRESENT") || !strings.Contains(active, "UNRESOLVED") || !strings.Contains(active, r.SourceDigest) {
		t.Fatal("source status/identity lost")
	}
	if !bytes.Equal(before, audit.JSON(r)) {
		t.Fatal("raw report mutated")
	}
}
func TestR09ActualPartialFindingCannotBypassCandidateGate(t *testing.T) {
	r := observedReport(t, "f2e2d550cf54")
	before := audit.JSON(r)
	bad := r.Findings[0].Suggestion
	basis := r.Quality.Candidates[0].Basis
	projected, history := readingProjection(r)
	if len(projected.Findings) != len(r.Findings) || projected.Findings[0].ID != r.Findings[0].ID || projected.Findings[0].Evidence != r.Findings[0].Evidence || len(history) < 2 {
		t.Fatal("finding/evidence/count lost")
	}
	active := activeText(Render(r, "sha"))
	if strings.Contains(active, bad) || strings.Contains(active, basis) || !strings.Contains(active, pendingProse) {
		t.Fatal("partial finding leaked active advice")
	}
	if !bytes.Equal(before, audit.JSON(r)) {
		t.Fatal("candidate aliases mutated raw report")
	}
}
func TestR04PackageCandidateUsesOriginalProseGate(t *testing.T) {
	f := boundFinding("f")
	f.Origin = "RULE"
	p := audit.PackageAudit{Directory: ".", FindingIDs: []string{f.ID}, Quality: &audit.QualityReport{
		Execution: "PARTIAL", Candidates: []audit.CandidateRecord{{
			ID: "candidate-0001", Original: f, Draft: f, Disposition: "unresolved", Basis: "unsafe basis",
		}},
	}}
	report := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Packages: []audit.PackageAudit{p}}}
	body := Render(report, "sha")
	if strings.Contains(activeText(body), f.Suggestion) || !strings.Contains(body, historyHeading) ||
		!strings.Contains(body, "quality.packages[0].quality.candidates[0]") {
		t.Fatal("package prose gate or history attribution failed")
	}
}
func TestR09PositiveSourceDiagnosticAndPendingSemanticScope(t *testing.T) {
	r := observedReport(t, "89c6c7e4809b")
	body := Render(r, "sha")
	p := r.Quality.BusinessChecks[0].Proposal
	if !strings.Contains(activeText(body), p.Basis) || strings.Contains(body, historyHeading) {
		t.Fatal("positive source diagnostic incorrectly hidden")
	}
	for _, s := range []string{"CANDIDATE_VIOLATION_REVIEW_REQUIRED", "内容仍待复核", "修复建议未执行验证"} {
		if !strings.Contains(body, s) {
			t.Fatal("pending scope missing", s)
		}
	}
}
func TestR09CandidateUnknownStatusChecksAndDuplicateBinding(t *testing.T) {
	for _, tc := range []struct {
		name, disposition string
		checks            []string
	}{
		{"missing", "", nil}, {"mixed case", "Accept", nil}, {"unknown", "approved", nil}, {"failed", "accept", []string{"BAD"}}, {"withdrawn", "withdraw", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := boundFinding("f")
			c := audit.CandidateRecord{ID: "c", Disposition: tc.disposition, Checks: tc.checks, Original: f, Draft: f, Basis: "unsafe basis"}
			r := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Candidates: []audit.CandidateRecord{c}}}
			active := activeText(Render(r, "sha"))
			if strings.Contains(active, f.Suggestion) || strings.Contains(active, f.Reason) {
				t.Fatal("bad finding prose escaped")
			}
		})
	}
	t.Run("shared finding id", func(t *testing.T) {
		f := boundFinding("f")
		f.Suggestion = "shared-unsafe"
		good := audit.CandidateRecord{ID: "good", Original: f, Draft: f, Disposition: "accept"}
		bad := good
		bad.ID = "bad"
		bad.Disposition = "unresolved"
		r := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Candidates: []audit.CandidateRecord{good, bad}}}
		if strings.Contains(activeText(Render(r, "sha")), f.Suggestion) {
			t.Fatal("good sibling bypassed unresolved binding")
		}
	})
	t.Run("unbound LLM", func(t *testing.T) {
		r := audit.Report{Findings: []audit.Finding{{ID: "orphan", Origin: "LLM", Suggestion: "unbound-advice"}}}
		if strings.Contains(activeText(Render(r, "sha")), "unbound-advice") {
			t.Fatal("missing review contract accepted")
		}
	})
}
func TestR09AcceptedCandidatesRemainUnreviewedAndUntested(t *testing.T) {
	for _, d := range []string{"accept", "revise"} {
		t.Run(d, func(t *testing.T) {
			f := boundFinding("f")
			f.Reason = "bounded reason"
			f.Suggestion = "bounded advice"
			f.Review = "UNREVIEWED"
			f.Verification = "NOT_TESTED"
			r := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED", Candidates: []audit.CandidateRecord{{ID: "c", Disposition: d, Original: f, Draft: f, Basis: "bounded basis"}}}}
			body := Render(r, "sha")
			if !strings.Contains(activeText(body), f.Suggestion) || !strings.Contains(body, "内容仍待复核") || !strings.Contains(body, "NOT_TESTED") {
				t.Fatal("pending advice promoted or discarded")
			}
		})
	}
}
func TestR09CandidateBindingContradictionsDoNotBecomeCurrentProse(t *testing.T) {
	mutations := map[string]func(*audit.Report){
		"missing candidate id":         func(r *audit.Report) { r.Quality.Candidates[0].ID = "" },
		"duplicate candidate id":       func(r *audit.Report) { r.Quality.Candidates = append(r.Quality.Candidates, r.Quality.Candidates[0]) },
		"duplicate current finding id": func(r *audit.Report) { r.Findings = append(r.Findings, r.Findings[0]) },
		"duplicate all-readable finding": func(r *audit.Report) {
			c := r.Quality.Candidates[0]
			c.ID = "second"
			r.Quality.Candidates = append(r.Quality.Candidates, c)
		},
		"foreign draft id":              func(r *audit.Report) { r.Quality.Candidates[0].Draft.ID = "foreign" },
		"foreign current evidence":      func(r *audit.Report) { r.Findings[0].Evidence.Quote = "foreign" },
		"foreign draft evidence":        func(r *audit.Report) { r.Quality.Candidates[0].Draft.Evidence.Quote = "foreign" },
		"invalid claim status":          func(r *audit.Report) { r.Quality.Candidates[0].ClaimsStatus = "INVALID" },
		"invalid transfer claim status": func(r *audit.Report) { r.Quality.Candidates[0].TransferClaimsStatus = "INVALID" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			f := boundFinding("f")
			c := audit.CandidateRecord{ID: "c", Original: f, Draft: f, Disposition: "accept"}
			r := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Candidates: []audit.CandidateRecord{c}}}
			mutate(&r)
			body := Render(r, "sha")
			if strings.Contains(activeText(body), f.Suggestion) || !strings.Contains(body, historyHeading) {
				t.Fatal("binding contradiction escaped quarantine")
			}
		})
	}
	for _, origin := range []string{"", "llm", "UNKNOWN"} {
		t.Run("unknown origin "+origin, func(t *testing.T) {
			f := boundFinding("f")
			f.Origin = origin
			r := audit.Report{Findings: []audit.Finding{f}}
			if strings.Contains(activeText(Render(r, "sha")), f.Suggestion) {
				t.Fatal("unknown origin treated as static source")
			}
		})
	}
}
func TestR09RejectedBindingKeepsOriginalPreconditionInHistory(t *testing.T) {
	f := boundFinding("f")
	c := audit.CandidateRecord{ID: "c", Original: f, Draft: f, Disposition: "unresolved", PreconditionBinding: &audit.PreconditionBinding{ModelText: "PRECONDITION_DIAGNOSTIC_ORIGINAL"}}
	r := audit.Report{Findings: []audit.Finding{f}, Quality: &audit.QualityReport{Candidates: []audit.CandidateRecord{c}}}
	before := audit.JSON(r)
	body := Render(r, "sha")
	if strings.Contains(activeText(body), "PRECONDITION_DIAGNOSTIC_ORIGINAL") || !strings.Contains(strings.TrimPrefix(body, activeText(body)), "PRECONDITION_DIAGNOSTIC_ORIGINAL") {
		t.Fatal("diagnostic original precondition lost or active")
	}
	if !bytes.Equal(before, audit.JSON(r)) {
		t.Fatal("raw precondition binding changed")
	}
}
func TestR09AllModelCheckFamiliesFailClosed(t *testing.T) {
	for _, family := range []string{"business_checks", "transfer_topic_checks", "source_return_checks", "caller_policy_checks"} {
		for _, state := range []string{"", "UNRESOLVED", "unknown", "source_consistent_review_required"} {
			t.Run(family+"/"+state, func(t *testing.T) {
				c := map[string]interface{}{"check_id": "x", "status": state, "model_proposal": map[string]interface{}{"check_id": "x", "disposition": "source_consistent"}}
				if proposalReadable(family, c) {
					t.Fatal("unknown contract allowed")
				}
			})
		}
	}
	cases := []struct{ family, status, source, disposition string }{
		{"business_checks", "SOURCE_CONSISTENT_REVIEW_REQUIRED", "GUARD_AND_MARKER_PRESENT", "source_consistent"},
		{"transfer_topic_checks", "CONDITIONAL_EFFECT_REVIEW_REQUIRED", "", "conditional_effect"},
		{"source_return_checks", "SOURCE_RELATION_REVIEW_REQUIRED", "RETURN_MATCH_WITHIN_SCOPE", "source_consistent"},
		{"source_return_checks", "SOURCE_MISMATCH_REVIEW_REQUIRED", "RETURN_MISMATCH", "source_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.family+"/"+tc.status, func(t *testing.T) {
			c := map[string]interface{}{"check_id": "x", "status": tc.status, "source_status": tc.source, "checks": []interface{}{}, "model_proposal": map[string]interface{}{"check_id": "x", "disposition": tc.disposition}}
			if !proposalReadable(tc.family, c) {
				t.Fatal("recognized bounded proposal hidden")
			}
			c["checks"] = []interface{}{"FAILED"}
			if proposalReadable(tc.family, c) {
				t.Fatal("failed check ignored")
			}
			c["checks"] = "[]"
			if proposalReadable(tc.family, c) {
				t.Fatal("malformed checks accepted")
			}
			c["checks"] = nil
			object(c["model_proposal"])["check_id"] = "foreign"
			if proposalReadable(tc.family, c) {
				t.Fatal("foreign proposal accepted")
			}
		})
	}
}
func TestR09TypedCheckProposalsAreRemovedOnlyFromDerivedCopy(t *testing.T) {
	r := audit.Report{Quality: &audit.QualityReport{
		TransferTopics: []audit.TransferTopicCheck{{ID: "tt", Status: "UNRESOLVED", Proposal: &audit.TransferTopicDecision{ID: "tt", Basis: "bad-transfer"}}},
		SourceReturns:  []audit.SourceReturnCheck{{ID: "rr", Status: "UNRESOLVED", Proposal: &audit.SourceReturnDecision{ID: "rr", Basis: "bad-return"}}},
		CallerChecks:   []audit.CallerPolicyCheck{{Method: "submit", Status: "UNSUPPORTED", Scope: "source scope retained"}},
	}}
	before := audit.JSON(r)
	p, h := readingProjection(r)
	if p.Quality.TransferTopics[0].Proposal != nil || p.Quality.SourceReturns[0].Proposal != nil || len(h) != 2 || p.Quality.CallerChecks[0].Scope != "source scope retained" {
		t.Fatal("scope loss or active rejected proposal")
	}
	if !bytes.Equal(before, audit.JSON(r)) {
		t.Fatal("raw typed pointers changed")
	}
}
func TestR09TraceEscapesMarkupAndV1ArtifactsRemainImmutable(t *testing.T) {
	r := observedReport(t, "db3d7b9f1d5e")
	r.Quality.BusinessChecks[0].Proposal.Basis = "</pre></details><script>bad()</script>"
	body := Render(r, "sha")
	if strings.Contains(body, "<script>") || strings.Contains(body, "</pre></details><script>") {
		t.Fatal("diagnostic markup injection")
	}
	store, report, raw, md := fixture(t)
	dir, _ := store.Dir(report.ID)
	for _, name := range []string{"report-view-v1.md", "report-view-v1.json"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte("frozen v1"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	v, e := Ensure(store, report.ID)
	if e != nil {
		t.Fatal(e)
	}
	again, e := Ensure(store, report.ID)
	if e != nil || !bytes.Equal(v.Markdown, again.Markdown) || v.Record.Schema != "delivery-reading-view/4" || filepath.Base(v.Path) != "report-view-v4-unreviewed.md" {
		t.Fatal("v2 idempotence/version", e)
	}
	for _, name := range []string{"report-view-v1.md", "report-view-v1.json"} {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		if string(b) != "frozen v1" {
			t.Fatal("old derived version changed")
		}
	}
	a, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	b, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	if !bytes.Equal(a, raw) || !bytes.Equal(b, md) {
		t.Fatal("raw artifacts rewritten")
	}
}
func TestR09ProjectionFailureDoesNotFallBackToUnsafeText(t *testing.T) {
	r := audit.Report{ID: "a", Findings: []audit.Finding{{ID: "f", Origin: "LLM", Suggestion: "must never be displayed"}}, Usage: audit.Usage{CostEstimateUSD: math.NaN()}}
	body := Render(r, "sha")
	if strings.Contains(body, "must never be displayed") || !strings.Contains(body, "READING_PROJECTION_FAILED") {
		t.Fatal("unsafe fallback after projection failure")
	}
}
func BenchmarkR09ReadingViewActualPartial(b *testing.B) {
	raw, e := os.ReadFile("testdata/f2e2d550cf54.json")
	if e != nil {
		b.Fatal(e)
	}
	var r audit.Report
	if e = json.Unmarshal(raw, &r); e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Render(r, "source-bound-raw-sha")
	}
}
