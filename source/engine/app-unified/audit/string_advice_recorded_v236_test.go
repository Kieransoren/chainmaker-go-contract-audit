package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Recheck preserved prose only; never inject it as fresh model inference or
// overwrite original automatic/content grades from the stopped233 study.
func TestV236All32StoppedProseInputsRetainSourceAndFieldBindings(t *testing.T) {
	type sourceFile struct {
		SHA   string `json:"sha256"`
		Bytes []byte `json:"bytes"`
	}
	type basis struct {
		Category string   `json:"category"`
		Evidence Evidence `json:"evidence"`
		Text     string   `json:"basis"`
	}
	type row struct {
		Case     string                `json:"case_id"`
		Block    int                   `json:"block"`
		Digest   string                `json:"source_digest"`
		Files    map[string]sourceFile `json:"source_files"`
		Findings []Finding             `json:"findings"`
		Bases    []basis               `json:"review_bases"`
	}
	raw, e := os.ReadFile("testdata/v236/stopped233-advice32.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []row
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 32 {
		t.Fatal("original32 required")
	}
	observed := []map[string]interface{}{}
	actualSuggestion, actualBasis := false, false
	findingFields, basisFields := 0, 0
	for _, r := range rows {
		dir := t.TempDir()
		for n, file := range r.Files {
			if Hash(file.Bytes) != file.SHA {
				t.Fatal(r.Case, n)
			}
			if e := AtomicWrite(filepath.Join(dir, n), file.Bytes); e != nil {
				t.Fatal(e)
			}
		}
		s := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
		if e := snapshotStage(context.Background(), s); e != nil {
			t.Fatal(e)
		}
		if s.source.Digest != r.Digest {
			t.Fatal(r.Case, "original snapshot changed")
		}
		witnesses := []StringAdviceWitness236{}
		for _, f := range r.Findings {
			findingFields++
			witnesses = append(witnesses, stringAdviceWitnesses236(s.source, f)...)
		}
		for _, b := range r.Bases {
			basisFields++
			f := Finding{Category: b.Category, Evidence: b.Evidence}
			witnesses = append(witnesses, stringAdviceWitnesses236(s.source, f, b.Text)...)
		}
		for _, w := range witnesses {
			if w.SourceDigest != r.Digest || w.Binding == nil {
				t.Fatal("unbound original text")
			}
			if r.Case == "a16c88b00bd5" && r.Block == 6 && w.Check == "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED" {
				actualSuggestion = actualSuggestion || w.Field == "suggestion"
				actualBasis = actualBasis || w.Field == "basis"
			}
		}
		observed = append(observed, map[string]interface{}{"case_id": r.Case, "block": r.Block, "original_source_digest": r.Digest, "witnesses": witnesses})
	}
	if !actualSuggestion || !actualBasis {
		t.Fatal("actual erroneous alternative was not checked in both fields")
	}
	if out := os.Getenv("AUDIT_STRING236_OBSERVATIONS"); out != "" {
		value := map[string]interface{}{"status": "PASS32_ORIGINAL_SOURCE_PROSE_BINDINGS_ACTUAL_ALTERNATIVE_FLAGGED", "original_reports": 32, "unique_known_sources": 16, "final_suggestion_fields": findingFields, "review_basis_fields": basisFields, "rows": observed, "actual_provider_requests": 0, "unknown_accuracy": nil, "original_scores_changed": false, "scope": "Deterministic diagnostic rescan of preserved stopped233 texts; no new discovery/review inference, automatic grade recomputation, independent accuracy or semantic approval. Every diagnostic needs content adjudication; no match is not a correct/safe verdict."}
		if e := os.WriteFile(out, JSON(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
