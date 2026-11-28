package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sourceFixture242 struct {
	ID       string         `json:"case_id"`
	Digest   string         `json:"source_digest"`
	Finding  Finding        `json:"finding"`
	Decision ReviewDecision `json:"decision"`
}

func sourceFixtures242(t testing.TB) []sourceFixture242 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v242/recorded.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []sourceFixture242
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 4 {
		t.Fatal("fixture count")
	}
	return rows
}
func session242(t testing.TB, path string, legacy bool) *unifiedSession {
	t.Helper()
	// Preserve the v242 model-selection experiment; current HOST repair has its
	// own ablation tests and must not rewrite this historical baseline.
	s := &unifiedSession{q: Request{Path: path, Project: "source-refs242", Model: qualityTestConfig(), LegacySourceRepairsForEvaluation: legacy, LegacyHostSourceRepairForEvaluation: true}, store: Store{Root: t.TempDir()}, r: Report{AIStatus: "OK", Quality: &QualityReport{Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}}
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	return s
}
func sourceDecision242(row sourceFixture242, id string, catalog []SourceFieldTemplate242) ReviewDecision {
	d := ReviewDecision{ID: id, Disposition: "revise", Basis: row.Decision.Basis, Claims: row.Decision.Claims, TransferClaims: row.Decision.TransferClaims, Patch: &ReviewPatch{}}
	for _, template := range catalog {
		if template.Field == "basis" {
			d.SourceBasis242 = template.ID
			d.Basis = ""
		} else {
			d.Patch.SourceFields242 = append(d.Patch.SourceFields242, SourceFieldRef242{template.Field, template.ID})
		}
	}
	if len(d.Patch.SourceFields242) == 0 {
		d.Patch = nil
		d.Disposition = "accept"
	}
	return d
}
func TestV242CatalogIsSourceDerivedAndCoversFourRecordedMechanisms(t *testing.T) {
	want := map[string]int{"f93f9d8c6568": 3, "d9a771e576e0": 2, "fac5cb3e00d3": 2, "8c854aab6874": 1}
	for _, row := range sourceFixtures242(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			if s.source.Digest != row.Digest {
				t.Fatal("source bytes changed")
			}
			catalog := sourceFieldRegistry242(s.source, row.Finding)
			if len(catalog) != want[row.ID] {
				t.Fatalf("missing source catalog: got %d want %d", len(catalog), want[row.ID])
			}
			for _, c := range catalog {
				if c.SourceDigest != s.source.Digest || c.PolicyDigest != Hash(JSON(s.source.Policy)) || ValidateEvidence(s.source, c.Evidence) != nil || len(c.ProofSHA) != 64 || len(c.Text) > 7200 || c.ID == "" {
					t.Fatal("invalid native provenance")
				}
			}
			changed := row.Finding
			changed.Reason = "different untrusted model wording"
			if Hash(JSON(sourceFieldRegistry242(s.source, changed))) != Hash(JSON(catalog)) {
				t.Fatal("model prose changed source field IDs")
			}
			old := session242(t, filepath.Join("testdata/v242/cases", row.ID), true)
			if len(sourceFieldRegistry242(old.source, row.Finding)) != 0 {
				t.Fatal("original241 ablation widened")
			}
		})
	}
}
func TestV242NativeSelectionsPreserveRawModelProposalAndUseSourceFields(t *testing.T) {
	for _, row := range sourceFixtures242(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			catalog := sourceFieldRegistry242(s.source, row.Finding)
			d := sourceDecision242(row, "candidate-0001", catalog)
			raw := string(JSON(d))
			records := []CandidateRecord{{ID: d.ID, Draft: row.Finding, Original: row.Finding}}
			out, e := applyReview(s.source, records, ReviewOutput{Decisions: []ReviewDecision{d}}, s.r.Quality.SDK)
			if e != nil || len(out) != 1 {
				t.Fatal("apply", e)
			}
			c := out[0]
			if c.Disposition == "unresolved" {
				t.Fatal("native fields rejected", c.Checks)
			}
			if c.SourceFields242 == nil || len(c.SourceFields242.Fields) != len(catalog) {
				t.Fatal("materialization missing")
			}
			if string(JSON(c.Proposal)) != raw || c.SourceFields242.RawDecisionSHA != Hash([]byte(raw)) {
				t.Fatal("raw model decision was rewritten")
			}
			effective := patchFinding(c.Draft, c.Proposal.Patch)
			for _, template := range catalog {
				var value string
				switch template.Field {
				case "reason":
					value = effective.Reason
				case "preconditions":
					value = effective.Preconditions
				case "suggestion":
					value = effective.Suggestion
				case "basis":
					value = c.Basis
				}
				if value != template.Text {
					t.Fatal("selected field not materialized", template.Field)
				}
			}
			encoded := JSON(c)
			var restored CandidateRecord
			if json.Unmarshal(encoded, &restored) != nil || restored.SourceFields242 == nil || len(restored.SourceFields242.Fields) != len(catalog) {
				t.Fatal("native provenance not persisted")
			}
			if restored.Proposal.Patch != nil && restored.Proposal.Patch.nativeFields242 != nil {
				t.Fatal("unexported trust data was loaded from JSON")
			}
		})
	}
}
func TestV242BadOrConflictingSelectionsNeverMaterialize(t *testing.T) {
	rows := sourceFixtures242(t)
	row := rows[0]
	s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
	catalog := sourceFieldRegistry242(s.source, row.Finding)
	for _, mode := range []string{"wrong_id", "wrong_field", "duplicate", "raw_conflict", "basis_in_patch", "other_source", "disabled", "changed_policy", "forged_evidence"} {
		t.Run(mode, func(t *testing.T) {
			copy := s.source
			f := row.Finding
			d := sourceDecision242(row, "candidate-0001", catalog)
			switch mode {
			case "wrong_id":
				d.Patch.SourceFields242[0].ID = "sf_forged"
			case "wrong_field":
				d.Patch.SourceFields242[0].Field = "suggestion"
			case "duplicate":
				d.Patch.SourceFields242 = append(d.Patch.SourceFields242, d.Patch.SourceFields242[0])
			case "raw_conflict":
				value := "untrusted replacement"
				d.Patch.Reason = &value
			case "basis_in_patch":
				d.Patch.SourceFields242 = append(d.Patch.SourceFields242, SourceFieldRef242{"basis", d.SourceBasis242})
			case "other_source":
				copy = session242(t, filepath.Join("testdata/v242/cases", rows[1].ID), false).source
			case "disabled":
				copy.sourceRepairs242 = false
			case "changed_policy":
				copy.Policy = Policy{Protected: map[string]string{"foreign": "deny"}}
			case "forged_evidence":
				f.Evidence.Quote += "forged"
			}
			m, failures := materializeSourceFields242(copy, f, &d)
			if m != nil || len(failures) != 1 || d.Patch.nativeFields242 != nil {
				t.Fatal("invalid selection partly committed")
			}
		})
	}
	var p ReviewPatch
	if json.Unmarshal([]byte(`{"nativeFields242":{"reason":"approved"}}`), &p) != nil || p.nativeFields242 != nil {
		t.Fatal("JSON injected native fields")
	}
}
func TestV242CapturedLedgerAndRelocationClaimsAreNewlyUnresolved(t *testing.T) {
	for _, row := range sourceFixtures242(t) {
		if row.ID != "fac5cb3e00d3" && row.ID != "8c854aab6874" {
			continue
		}
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			failures := sourceRepairFieldFailures242(s.source, row.Finding, row.Decision.Basis)
			if len(failures) == 0 {
				t.Fatal("captured bad field not guarded")
			}
			legacy := session242(t, filepath.Join("testdata/v242/cases", row.ID), true)
			if len(sourceRepairFieldFailures242(legacy.source, row.Finding, row.Decision.Basis)) != 0 {
				t.Fatal("original241 guard changed")
			}
		})
	}
}
func TestV242WholeReviewUsesOneSourceSelectionCorrection(t *testing.T) {
	for _, row := range sourceFixtures242(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			s.r.Findings = []Finding{row.Finding}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				wire, _ := json.Marshal(in)
				if len(wire)+len(prompt) > 48000 {
					t.Fatal("real transport context would exceed cap", calls, len(wire)+len(prompt))
				}
				items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
				if len(items) != 1 {
					t.Fatal("candidate count")
				}
				if items[0]["source_field_catalog242"] == nil || !strings.Contains(prompt, "SOURCE FIELD REFERENCES") {
					t.Fatal("source reference protocol missing")
				}
				id := items[0]["candidate_id"].(string)
				d := ReviewDecision{ID: id, Disposition: "accept", Basis: row.Decision.Basis, Claims: row.Decision.Claims, TransferClaims: row.Decision.TransferClaims}
				if calls == 2 {
					if !strings.Contains(prompt, reviewRepairContract) {
						t.Fatal("unexpected second stage")
					}
					d = sourceDecision242(row, id, sourceFieldRegistry242(s.source, row.Finding))
				}
				if calls > 2 {
					t.Fatal("unbounded correction")
				}
				*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{d}}
				return Usage{Requests: 0, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil {
				t.Fatal(e)
			}
			if calls != 2 || len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition == "unresolved" {
				if trace := s.r.Quality.ReviewRepair; trace != nil {
					t.Log("repair trace", trace.Status, trace.Error, trace.CallsAdded, trace.MessageBytes203, trace.PrettyMessageBytes203, trace.ContextParts242)
				}
				for _, call := range s.r.Quality.Calls {
					t.Log("call", call.Stage, call.Error, call.Usage.CostKnownUSD)
				}
				t.Fatal("source correction failed", calls, s.r.Diagnostics, s.r.Quality.Candidates[0].Checks)
			}
			c := s.r.Quality.Candidates[0]
			if c.SourceFields242 == nil || s.r.Quality.ReviewRepair == nil || s.r.Quality.ReviewRepair.CallsAdded != 1 {
				t.Fatal("source materialization/correction trace lost")
			}
			for name, field := range c.SourceFields242.Fields {
				var value string
				switch name {
				case "reason":
					value = s.r.Findings[0].Reason
				case "preconditions":
					value = s.r.Findings[0].Preconditions
				case "suggestion":
					value = s.r.Findings[0].Suggestion
				case "basis":
					value = c.Basis
				}
				if value != field.Text {
					t.Fatal("final field changed after source rendering", name)
				}
			}
			if dir := os.Getenv("AUDIT_REPLAY_REPORT_DIR242"); dir != "" {
				if e := os.MkdirAll(dir, 0700); e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(dir, row.ID+".json")
				if e := AtomicWrite(path, JSON(map[string]interface{}{"evaluation": "recorded source and SCRIPTED field selection, no provider or source execution", "case_id": row.ID, "stage_calls": calls, "report": s.r})); e != nil {
					t.Fatal(e)
				}
			}
			if s.r.Quality.SourceExecuted || s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Usage.Requests != 0 {
				t.Fatal("execution/semantic approval inflated")
			}
		})
	}
}
