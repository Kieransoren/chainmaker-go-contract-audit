package audit

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"
)

func TestV244Recorded79FullCandidateGateReplay(t *testing.T) {
	raw, err := os.ReadFile("testdata/v243/recorded-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []capturedRejectedList223
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 79 {
		t.Fatal("79-case denominator", err)
	}
	changed, candidates := 0, 0
	var results []map[string]interface{}
	for _, row := range rows {
		dir, s := materializeRejectedSource223(t, row)
		first := ReviewOutput{Decisions: []ReviewDecision{}}
		base := []CandidateRecord{}
		for _, c := range row.Report.Quality.Candidates {
			if c.Proposal != nil {
				base = append(base, c)
				first.Decisions = append(first.Decisions, *c.Proposal)
			}
		}
		if len(base) == 0 {
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "candidate_units": 0, "changed": false})
			continue
		}
		candidates += len(base)
		checked, err := applyReview(s, base, first, sdkReference(s))
		if err != nil {
			t.Fatal(row.CaseID, err)
		}
		session := &unifiedSession{q: Request{Path: dir}, source: s, r: Report{Quality: &QualityReport{SDK: sdkReference(s)}}}
		updated := session.hostSourceRepair(context.Background(), base, first, checked, first)
		caseChanged := false
		for i, before := range checked {
			after := updated[i]
			if before.Disposition != after.Disposition || stableChecks243(before.Checks) != stableChecks243(after.Checks) {
				changed++
				caseChanged = true
				if row.CaseID != "d9a771e576e0" || before.Disposition != "unresolved" || after.Disposition != "revise" || len(after.Checks) != 0 || after.HostSourceDecision244 == nil {
					t.Fatalf("unexpected candidate change: %s %s => %s", row.CaseID, JSON(before), JSON(after))
				}
			}
			if string(JSON(after.Proposal)) != string(JSON(before.Proposal)) || string(JSON(after.Original)) != string(JSON(before.Original)) {
				t.Fatal("original/model mutated", row.CaseID)
			}
		}
		results = append(results, map[string]interface{}{"case_id": row.CaseID, "candidate_units": len(base), "changed": caseChanged, "host_trace": session.r.Quality.HostSourceRepair244})
	}
	if changed != 1 {
		t.Fatal("expected one source-proof repair only", changed)
	}
	if output := os.Getenv("AUDIT_CORPUS_OUTPUT244"); output != "" {
		f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(map[string]interface{}{"unique_cases": len(rows), "candidate_units": candidates, "changed_candidates": changed, "new_provider_requests": 0, "scope": "Full applyReview gates on recorded terminal candidate inputs, not a new complete79 model audit", "results": results}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestV244FourConcurrentRepairsHaveIsolatedProvenance(t *testing.T) {
	row := capturedLoop244(t)
	dir, s := materializeRejectedSource223(t, row.capturedRejectedList223)
	var wg sync.WaitGroup
	errors := make(chan string, 4)
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var base CandidateRecord
			var first ReviewOutput
			json.Unmarshal(JSON(row.Report.Quality.Candidates[0]), &base)
			json.Unmarshal(JSON(row.Review), &first)
			checked, err := applyReview(s, []CandidateRecord{base}, first, sdkReference(s))
			if err != nil {
				errors <- err.Error()
				return
			}
			session := &unifiedSession{q: Request{Path: dir}, source: s, r: Report{Quality: &QualityReport{SDK: sdkReference(s)}}}
			out := session.hostSourceRepair(context.Background(), []CandidateRecord{base}, first, checked, first)
			if len(out) != 1 || out[0].Disposition != "revise" || len(out[0].Checks) != 0 || out[0].SourceFields242 == nil || out[0].SourceFields242.SourceDigest != s.Digest || len(session.r.Quality.Calls) != 0 {
				errors <- "bad concurrent result"
			}
		}()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

var repairSink244 []CandidateRecord

func BenchmarkV244RepairDispatch(b *testing.B) {
	row := capturedLoop244(b)
	setup := session242(b, "testdata/v242/cases/d9a771e576e0", false)
	if setup.source.Digest != row.SourceDigest {
		b.Fatal("captured benchmark source mismatch")
	}
	base := []CandidateRecord{row.Report.Quality.Candidates[0]}
	checked, err := applyReview(setup.source, base, row.Review, sdkReference(setup.source))
	if err != nil {
		b.Fatal(err)
	}
	model := qualityTestConfig()
	model.Kind = "recorded-callback" // Benchmark excludes HTTP and budget persistence.
	for _, modern := range []bool{false, true} {
		name := "v243"
		if modern {
			name = "v244"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				source := setup.source
				source.hostSourceRepair244 = modern
				session := &unifiedSession{q: Request{Model: model}, source: source, r: Report{Quality: &QualityReport{SDK: sdkReference(source), Calls: []QualityCall{{Stage: "candidate_review", Usage: Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}}}}}, caller: func(_ context.Context, _ ModelConfig, _ string, _ interface{}, output interface{}) (Usage, error) {
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal(JSON(row.Repair), output)
				}}
				out, err := session.repairReview(context.Background(), base, row.Review, checked, nil)
				if err != nil || len(out) != 1 {
					b.Fatal("repair replay", err)
				}
				repairSink244 = out
			}
		})
	}
}
