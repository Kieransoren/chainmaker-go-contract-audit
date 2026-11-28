package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func capturedContracts233(t *testing.T) []capturedBusiness227 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v233/actual232-source-contract-failures.json")
	if e != nil || Hash(raw) != "4c1726852847d524b2a1fba02c432b795e9c77974bd8298749775b37838f3d99" {
		t.Fatal("actual232 fixture", e)
	}
	var rows []capturedBusiness227
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("actual pair missing")
	}
	return rows
}
func TestV233NumericContractShapesAndMathematicalIntervals(t *testing.T) {
	for _, tc := range []struct {
		name, kind   string
		before, safe bool
	}{{"safe8", "int8", true, true}, {"changed16", "int16", true, false}, {"safe32", "int32", true, true}, {"after_cast8", "int8", false, false}, {"after_cast32", "int32", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			lo, hi := "400", "90000"
			if tc.kind == "int8" || !tc.before {
				lo, hi = "1", "120"
			}
			cast := `q:=` + tc.kind + `(n);`
			guard := `if n>` + hi + `||n<` + lo + `{return sdk.Error("range")};`
			body := guard + cast
			if !tc.before {
				body = cast + strings.ReplaceAll(strings.ReplaceAll(guard, "if n>", "if q>"), "||n<", "||q<")
			}
			s := fixture(t, factPrefix+`func record(raw string)any{n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};`+body+`return store(strconv.FormatInt(int64(q),10))}`, "")
			s.numericGuardForms232 = true
			s.sourceContracts233 = true
			s.numericValueChange225 = true
			s.qualityFacts = nil
			facts := factsFor(s)
			if len(facts.Numeric) != 1 {
				t.Fatal("trace", string(JSON(facts)))
			}
			n := facts.Numeric[0]
			proofs := numericIntervalProofs233(s)
			if len(proofs) != 1 || proofs[0]["entire_admitted_interval_fits_target"] != tc.safe || proofs[0]["source_digest"] != s.Digest {
				t.Fatal("certificate", string(JSON(proofs)))
			}
			c := CandidateRecord{ID: "one", Draft: Finding{Category: "CM-G05", Evidence: n.Evidence}}
			contracts := numericClaimContracts233(s, c)
			if len(contracts) != 1 {
				t.Fatal("contract missing")
			}
			template := contracts[0]["withdraw_safe_exact_template"].(EvidenceClaim)
			var fields map[string]interface{}
			json.Unmarshal(JSON(template), &fields)
			if len(fields) != 2 || template.FactID != n.ID || template.Kind != "safe_narrowing_range" {
				t.Fatal("safe variant polluted", fields)
			}
			decision := ReviewDecision{Disposition: "withdraw", Claims: []EvidenceClaim{template}}
			checks, _ := verifyEvidenceClaims(s, c.Draft, decision)
			if (len(checks) == 0) != tc.safe {
				t.Fatal("strict safe verifier", checks)
			}
			examples := contracts[0]["source_recomputed_risk_examples"].([]EvidenceClaim)
			if !tc.safe && len(examples) == 0 {
				t.Fatal("real risk witness lost")
			}
			if tc.safe && len(examples) != 0 {
				t.Fatal("false arithmetic witness")
			}
			for _, example := range examples {
				checks, _ := verifyEvidenceClaims(s, c.Draft, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{example}})
				if len(checks) != 0 {
					t.Fatal("generated witness not recomputed", checks)
				}
			}
		})
	}
}
func TestV233NumericContractsRemainSourceAndCandidateBound(t *testing.T) {
	row := capturedContracts233(t)[0]
	_, s := rangeSnapshot232(t, row, false)
	c := CandidateRecord{ID: "one", Draft: row.Report.Findings[0]}
	for _, mode := range []string{"valid", "disabled", "foreign_source", "foreign_manifest", "bad_evidence", "other_category"} {
		t.Run(mode, func(t *testing.T) {
			copy := s
			candidate := c
			switch mode {
			case "disabled":
				copy.sourceContracts233 = false
			case "foreign_source":
				copy.Digest = Hash([]byte("different"))
			case "foreign_manifest":
				copy.Manifest.Files = nil
			case "bad_evidence":
				candidate.Draft.Evidence.Quote = "not source"
			case "other_category":
				candidate.Draft.Category = "CM-G04"
			}
			got := numericClaimContracts233(copy, candidate)
			if (len(got) > 0) != (mode == "valid") {
				t.Fatal(mode, string(JSON(got)))
			}
		})
	}
}
func TestV233ActualExtraFieldsNotNormalizedAndCurrentModelCorrection(t *testing.T) {
	row := capturedContracts233(t)[0]
	for _, mode := range []string{"original_bad_shape", "correct_model_shape", "false_witness", "repair_disabled", "legacy232"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := rangeSnapshot232(t, row, false)
			legacy := mode == "legacy232"
			calls := 0
			caller := func(ctx context.Context, cfg ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("unbounded correction")
				}
				data := input.(map[string]interface{})
				_, has := data["source_numeric_interval_proofs233"]
				if has == legacy {
					t.Fatal("proof registry missing or leaked to original232")
				}
				if calls > 1 && !legacy {
					items := data["candidates"].([]map[string]interface{})
					if len(items) != 1 || items[0]["numeric_claim_contracts233"] == nil || !strings.Contains(prompt, "DISJOINT exact keys") {
						t.Fatal("review/repair typed protocol missing")
					}
				}
				raw := row.Report.Quality.Calls[calls-1].RawOutput
				if calls == 3 && mode == "correct_model_shape" {
					n := factsFor(s).Numeric[0]
					raw = string(JSON(ReviewOutput{Decisions: []ReviewDecision{{ID: "candidate-0001", Disposition: "withdraw", Basis: "原始范围400至90000位于int32范围内，窄化不改变数值。ParseInt与SDK错误由源码检查；没有执行源码。", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "safe_narrowing_range"}}}}}))
				}
				if calls == 3 && mode == "false_witness" {
					n := factsFor(s).Numeric[0]
					raw = string(JSON(ReviewOutput{Decisions: []ReviewDecision{{ID: "candidate-0001", Disposition: "accept", Basis: "错误见证", Claims: []EvidenceClaim{valueChangeClaim225(n, "90000")}}}}))
				}
				maximum := cfg.MaxOutputTokens
				if maximum <= 0 {
					maximum = 1800
				}
				body := JSON(map[string]interface{}{"model": cfg.Model, "temperature": 0, "max_tokens": maximum, "thinking": map[string]string{"type": "disabled"}, "response_format": map[string]string{"type": "json_object"}, "messages": []map[string]string{{"role": "system", "content": prompt}, {"role": "user", "content": string(JSON(input))}}})
				if tap, ok := ctx.Value(qualityRequestHashKey{}).(func(string)); ok {
					tap(Hash(body))
				}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(raw)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal([]byte(raw), output)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "contracts233", Mode: "audit", Model: qualityTestConfig(), LegacySourceContractsForEvaluation: legacy, DisableReviewRepairForEvaluation: mode == "repair_disabled"}, caller)
			want, count := "PARTIAL", 3
			if mode == "correct_model_shape" {
				want = "COMPLETE"
			}
			if mode == "repair_disabled" {
				count = 2
			}
			if e != nil || calls != count || r.Quality.Execution != want {
				for _, candidate := range r.Quality.Candidates {
					t.Log("candidate checks", candidate.Disposition, candidate.Checks)
				}
				if r.Quality.ReviewRepair != nil {
					t.Log("repair", r.Quality.ReviewRepair.Status, r.Quality.ReviewRepair.Error)
				}
				t.Fatal(mode, e, calls, r.Quality.Execution)
			}
			if mode == "original_bad_shape" {
				trace := r.Quality.ReviewRepair
				if trace == nil || trace.Output == nil || trace.Output.Decisions[0].Claims[0].Input != "400" || trace.Status != "STILL_UNRESOLVED" {
					t.Fatal("extra fields silently dropped", string(JSON(trace)))
				}
			}
			if mode == "correct_model_shape" && len(r.Findings) != 0 {
				t.Fatal("safe result not withdrawn")
			}
			if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
		})
	}
}
