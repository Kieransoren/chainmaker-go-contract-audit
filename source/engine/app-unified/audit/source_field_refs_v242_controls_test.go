package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestV242EvidencePoolPreservesExactPlansIntegersAndSource(t *testing.T) {
	row := sourceFixtures242(t)[0]
	s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false).source
	fn, ok := sourceOwner242(s, row.Finding)
	if !ok {
		t.Fatal("source owner")
	}
	e := fn.unit.evidence(fn.decl)
	plan := map[string]interface{}{"evidence": []Evidence{e, e}, "large_integer": json.Number("9223372036854775807"), "negative_integer": json.Number("-9223372036854775808")}
	files := []map[string]string{{"path": "logic.go", "data": "unchanged source bytes"}}
	sdk := sdkReference(s)
	data := map[string]interface{}{"files": files, "sdk_reference": sdk, "business_policy": s.Policy, "source_facts": map[string]interface{}{"same_evidence": e}, "candidates": []map[string]interface{}{{"candidate_id": "candidate-0001", "finding": row.Finding, "repair_field_plan": plan}}}
	filesBefore, sdkBefore, policyBefore := Hash(JSON(files)), Hash(JSON(sdk)), Hash(JSON(s.Policy))
	planBefore := Hash(JSON(plan))
	stats := compactRepairEvidence242(s, data)
	if stats == nil || stats.PoolEntries != 1 || stats.References != 3 || stats.PlanSHA["candidate-0001"] != stats.ExpandedSHA["candidate-0001"] {
		t.Fatal("pool or roundtrip changed facts", stats)
	}
	if Hash(JSON(data["files"])) != filesBefore || Hash(JSON(data["sdk_reference"])) != sdkBefore || Hash(JSON(data["business_policy"])) != policyBefore || Hash(JSON(plan)) != planBefore {
		t.Fatal("source/SDK/policy or typed validation plan mutated")
	}
	items := data["candidates"].([]map[string]interface{})
	if _, ok := items[0]["finding"].(Finding); !ok {
		t.Fatal("candidate type mutated")
	}
	wire, _ := json.Marshal(data)
	if e := validateModelInput210(wire); e != nil {
		t.Fatal("compacted input invalid", e)
	}
	pool := data["source_repair_evidence_pool242"].(map[string]interface{})
	raw := items[0]["repair_field_plan"].(json.RawMessage)
	var generic interface{}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&generic) != nil {
		t.Fatal("decode")
	}
	expanded, ok := expandRepairEvidence242(generic, pool)
	if !ok {
		t.Fatal("expand")
	}
	value := expanded.(map[string]interface{})
	if value["large_integer"].(json.Number).String() != "9223372036854775807" || value["negative_integer"].(json.Number).String() != "-9223372036854775808" {
		t.Fatal("signed64 precision lost")
	}
	if _, ok := expandRepairEvidence242(map[string]interface{}{"evidence_ref242": "missing"}, pool); ok {
		t.Fatal("missing evidence reference accepted")
	}
	if _, ok := expandRepairEvidence242(map[string]interface{}{"evidence_ref242": "missing", "extra": true}, pool); ok {
		t.Fatal("ambiguous reference accepted")
	}
}
func TestV242UnchangedBadModelReplyStaysUnresolvedAfterOneCorrection(t *testing.T) {
	for _, row := range sourceFixtures242(t) {
		t.Run(row.ID, func(t *testing.T) {
			s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
			s.r.Findings = []Finding{row.Finding}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				calls++
				id := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]["candidate_id"].(string)
				*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{{ID: id, Disposition: "accept", Basis: row.Decision.Basis, Claims: row.Decision.Claims, TransferClaims: row.Decision.TransferClaims}}}
				return Usage{Requests: 0, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil {
				t.Fatal(e)
			}
			if calls != 2 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition != "unresolved" || s.r.Quality.ReviewRepair == nil || s.r.Quality.ReviewRepair.CallsAdded != 1 {
				t.Fatal("bad repeated content passed or repair unbounded", calls)
			}
		})
	}
}
func literalSourceDecision242(row sourceFixture242, id string, catalog []SourceFieldTemplate242) ReviewDecision {
	d := ReviewDecision{ID: id, Disposition: "revise", Basis: row.Decision.Basis, Claims: row.Decision.Claims, TransferClaims: row.Decision.TransferClaims, Patch: &ReviewPatch{}}
	for _, field := range catalog {
		v := field.Text
		switch field.Field {
		case "reason":
			d.Patch.Reason = &v
		case "preconditions":
			d.Patch.Preconditions = &v
		case "suggestion":
			d.Patch.Suggestion = &v
		case "basis":
			d.Basis = v
		}
	}
	return d
}
func BenchmarkV242RecordedReviewStage(b *testing.B) {
	for _, row := range sourceFixtures242(b) {
		row := row
		for _, mode := range []string{"baseline241_literal", "candidate242_literal", "candidate242_refs"} {
			mode := mode
			b.Run(row.ID+"/"+mode, func(b *testing.B) {
				template := session242(b, filepath.Join("testdata/v242/cases", row.ID), mode == "baseline241_literal")
				current := session242(b, filepath.Join("testdata/v242/cases", row.ID), false)
				catalog := sourceFieldRegistry242(current.source, row.Finding)
				inputBytes, outputBytes, promptBytes, calls := 0, 0, 0, 0
				call := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
					wire, _ := json.Marshal(in)
					inputBytes = len(wire)
					promptBytes = len(prompt)
					calls++
					id := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]["candidate_id"].(string)
					d := literalSourceDecision242(row, id, catalog)
					if mode == "candidate242_refs" {
						d = sourceDecision242(row, id, catalog)
					}
					response := ReviewOutput{Decisions: []ReviewDecision{d}}
					raw, _ := json.Marshal(response)
					outputBytes = len(raw)
					*out.(*ReviewOutput) = response
					return Usage{Requests: 0, CostKnownUSD: true}, nil
				}
				once := func() {
					calls = 0
					report := template.r
					quality := *template.r.Quality
					report.Quality = &quality
					report.Findings = []Finding{row.Finding}
					s := &unifiedSession{q: template.q, store: template.store, source: template.source, r: report, caller: call}
					if e := reviewStage(context.Background(), s); e != nil {
						b.Fatal(e)
					}
					if calls != 1 || len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 || s.r.Quality.Candidates[0].Disposition == "unresolved" {
						b.Fatal("correct source statement rejected", s.r.Diagnostics, s.r.Quality.Candidates[0].Checks)
					}
					if s.r.Quality.SourceExecuted || s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" {
						b.Fatal("approval inflated")
					}
				}
				once()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					once()
				}
				b.ReportMetric(float64(inputBytes), "input-json-B")
				b.ReportMetric(float64(outputBytes), "output-json-B")
				b.ReportMetric(float64(promptBytes), "system-prompt-B")
				b.ReportMetric(float64(promptBytes+inputBytes), "message-B")
				b.ReportMetric(float64(calls), "scripted-calls/op")
			})
		}
	}
}

func TestV242SourceEffectAndRelocationGuardPolarity(t *testing.T) {
	rows := sourceFixtures242(t)
	ledger := rows[2]
	if ledger.ID != "fac5cb3e00d3" {
		t.Fatal("ledger fixture order")
	}
	ls := session242(t, filepath.Join("testdata/v242/cases", ledger.ID), false).source
	for _, tc := range []struct {
		name, text string
		reject     bool
	}{
		{"positive", "需要 PutState 成功才会真正落账", true},
		{"quoted_criticism", "“需要 PutState 成功才会真正落账”的表述缺乏运行时证据支持", false},
		{"negated", "并非需要 PutState 成功才会真正落账", false},
		{"response_only", "所示源码的 Success 路径要求 PutState 返回 nil，实际落账另行核验", false},
		{"different_sdk", "需要 DeleteState 成功才会真正落账", false},
	} {
		t.Run("ledger_"+tc.name, func(t *testing.T) {
			f := ledger.Finding
			f.Reason = ""
			f.Preconditions = tc.text
			f.Suggestion = ""
			failures := sourceRepairFieldFailures242(ls, f, "")
			if (len(failures) > 0) != tc.reject {
				t.Fatal("assertion polarity mismatch", failures)
			}
		})
	}
	relocation := rows[3]
	if relocation.ID != "8c854aab6874" {
		t.Fatal("relocation fixture order")
	}
	rs := session242(t, filepath.Join("testdata/v242/cases", relocation.ID), false).source
	for _, tc := range []struct {
		name, text string
		reject     bool
	}{
		{"tuple_in_response", "将额外写入移动到 Settle 的重复拒绝判断后，if e := sdk.Instance.PutState(\"x\",\"y\",\"z\"); e != nil { return \"\",e }", true},
		{"response_error", "将额外写入移动到 Settle 的重复拒绝判断后，失败时 return sdk.Error(e.Error())", false},
		{"explicit_helper_context", "将额外写入移动到 Settle 的拒绝判断后。ReadTag 内保留 return \"\",e 传播读取错误", false},
		{"no_migration", "ReadTag 返回两个值，读取失败时 return \"\",e；未设计写入迁移", false},
	} {
		t.Run("advice_"+tc.name, func(t *testing.T) {
			f := relocation.Finding
			f.Reason = ""
			f.Preconditions = ""
			f.Suggestion = tc.text
			failures := sourceRepairFieldFailures242(rs, f, "")
			if (len(failures) > 0) != tc.reject {
				t.Fatal("relocation context mismatch", failures)
			}
		})
	}
}

func TestV242LegacyClaimPolicyRetainsHistoricalProtocol(t *testing.T) {
	row := sourceFixtures242(t)[0]
	s := session242(t, filepath.Join("testdata/v242/cases", row.ID), false)
	if !s.source.sourceRepairs242 {
		t.Fatal("current bundle not enabled")
	}
	s.q.LegacyClaimEvidenceForEvaluation = true
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if s.source.sourceRepairs242 || len(sourceFieldRegistry242(s.source, row.Finding)) != 0 || sourceNativeReviewOnly242(s.source, []CandidateRecord{{Draft: row.Finding}}) {
		t.Fatal("current protocol leaked into historical claim-policy bundle")
	}
}
