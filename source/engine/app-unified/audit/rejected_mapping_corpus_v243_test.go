package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func stableChecks243(checks []string) string {
	seen := map[string]bool{}
	var unique []string
	for _, check := range checks {
		if !seen[check] {
			seen[check] = true
			unique = append(unique, check)
		}
	}
	sort.Strings(unique)
	return strings.Join(unique, ",")
}

func TestV243Recorded79FieldChecks(t *testing.T) {
	raw, err := os.ReadFile("testdata/v243/recorded-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []capturedRejectedList223
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 79 {
		t.Fatal("corpus denominator", err)
	}
	seen := map[string]bool{}
	changed, totalUnits := 0, 0
	var results []map[string]interface{}
	for _, row := range rows {
		if seen[row.CaseID] {
			t.Fatal("duplicate case")
		}
		seen[row.CaseID] = true
		_, source := materializeRejectedSource223(t, row)
		old := source
		old.rejectedMappingScope243 = false
		modern := source
		modern.rejectedMappingScope243 = true
		units := map[string]Finding{}
		for _, candidate := range row.Report.Quality.Candidates {
			units[candidate.ID+"/original"] = candidate.Original
			units[candidate.ID+"/draft"] = candidate.Draft
			basis := candidate.Draft
			basis.Reason, basis.Preconditions, basis.Suggestion = candidate.Basis, "", ""
			units[candidate.ID+"/basis"] = basis
		}
		for _, finding := range row.Report.Findings {
			units["active/"+finding.ID] = finding
		}
		var labels []string
		for label := range units {
			labels = append(labels, label)
		}
		sort.Strings(labels)
		var unitResults []map[string]interface{}
		for _, label := range labels {
			unit := units[label]
			before, after := stableChecks243(factualChecks(old, unit)), stableChecks243(factualChecks(modern, unit))
			totalUnits++
			if before != after {
				changed++
				if row.CaseID != "43c278e19035" || label != "candidate-0001/basis" || before != "NUMERIC_TRIGGER_EXAMPLE_REJECTED:4294967696" || after != "" {
					t.Fatalf("unexpected field change: %s %s %s => %s", row.CaseID, label, before, after)
				}
			}
			unitResults = append(unitResults, map[string]interface{}{"unit": label, "v242_checks": before, "v243_checks": after})
		}
		results = append(results, map[string]interface{}{"case_id": row.CaseID, "units": unitResults})
	}
	if changed != 1 {
		t.Fatal("expected exactly one source-correct basis correction", changed)
	}
	if output := os.Getenv("AUDIT_REPLAY_OUTPUT243"); output != "" {
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		value := map[string]interface{}{"scope": "Recorded final original/draft/basis and active-finding factual checks, not full79 model or full audit rerun", "unique_cases": len(rows), "finding_or_basis_units": totalUnits, "changed_units": changed, "new_provider_requests": 0, "source_executed": false, "results": results}
		if err := json.NewEncoder(f).Encode(value); err != nil {
			t.Fatal(err)
		}
	}
}

var factualChecksSink243 []string

func BenchmarkV243FactualChecks(b *testing.B) {
	raw, err := os.ReadFile("testdata/v243/rejected-mapping.json")
	if err != nil {
		b.Fatal(err)
	}
	var row capturedRejectedList223
	if err := json.Unmarshal(raw, &row); err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	for _, file := range row.SourceFiles {
		if !SafeRelative(file.Path) || Hash([]byte(file.Source)) != file.SHA256 {
			b.Fatal("fixture pin")
		}
		path := filepath.Join(dir, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(file.Source), 0600); err != nil {
			b.Fatal(err)
		}
	}
	session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil {
		b.Fatal(err)
	}
	if session.source.Digest != row.SourceDigest {
		b.Fatal("source digest")
	}
	c := row.Report.Quality.Candidates[0]
	for _, text := range []struct{ name, text string }{
		{"captured_negative_mapping", row.Review.Decisions[0].Basis},
		{"positive_only", "声明范围400至90000先检查后转换，所有被接纳的输入均可无损转为int32。"},
	} {
		for _, modern := range []bool{false, true} {
			name := "v242"
			if modern {
				name = "v243"
			}
			b.Run(text.name+"/"+name, func(b *testing.B) {
				s := session.source
				s.rejectedMappingScope243 = modern
				f := c.Draft
				f.Reason, f.Preconditions, f.Suggestion = text.text, "", ""
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					factualChecksSink243 = factualChecks(s, f)
				}
			})
		}
	}
}
