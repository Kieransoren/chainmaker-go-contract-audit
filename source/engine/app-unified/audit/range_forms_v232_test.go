package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func capturedRange232(t *testing.T) []capturedBusiness227 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v232/actual231-int32-false-positive.json")
	if e != nil || Hash(raw) != "55b2e77f9be403c34b84edc7bdf17c27aa5c136eb840543a6b7a2783e9304d45" {
		t.Fatal("actual paired fixture changed", e)
	}
	var rows []capturedBusiness227
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("actual pair missing")
	}
	return rows
}
func rangeSnapshot232(t *testing.T, row capturedBusiness227, legacy bool) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	for n, f := range row.Files {
		if Hash(f.Bytes) != f.SHA {
			t.Fatal("source pin")
		}
		if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
			t.Fatal(e)
		}
	}
	session := &unifiedSession{q: Request{Path: dir, LegacyNumericGuardFormsForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
	if e := snapshotStage(context.Background(), session); e != nil || session.source.Digest != row.Report.SourceDigest {
		t.Fatal("snapshot", e)
	}
	return dir, session.source
}
func TestV232ActualInt32FalsePositiveRequiresSourceNumericProof(t *testing.T) {
	row := capturedRange232(t)[1]
	_, s := rangeSnapshot232(t, row, false)
	facts := factsFor(s)
	if len(facts.Numeric) != 1 || facts.PolicyVersion != "source-facts/1.6.0" {
		t.Fatal("equivalent guard lost", string(JSON(facts)))
	}
	n := facts.Numeric[0]
	if n.Min != 400 || n.Max != 90000 || n.Bits != 32 || n.ParseBits != 64 || !n.RangeBeforeNarrow {
		t.Fatal(n)
	}
	for _, v := range []string{"400", "65535", "65536", "90000", "+00400"} {
		x := n.evaluate(v)
		if !x.Parsed || !x.Passes {
			t.Fatal("source acceptance", x)
		}
	}
	if n.evaluate("90000").Converted != "90000" {
		t.Fatal("int32 arithmetic incorrect")
	}
	f := row.Report.Findings[0]
	if len(requiredClaimFacts(s, f)) != 1 {
		t.Fatal("missing candidate-specific claim obligation")
	}
	for _, d := range []ReviewDecision{
		{Disposition: "accept"},
		{Disposition: "accept", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "safe_narrowing_range"}}},
		{Disposition: "accept", Claims: []EvidenceClaim{valueChangeClaim225(n, "90000")}},
		{Disposition: "accept", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "numeric_bypass", Input: "90000", Parsed: boolRef(true), Converted: "90000", Passes: boolRef(true)}}},
	} {
		if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) == 0 {
			t.Fatal("false overflow accepted", string(JSON(d)))
		}
	}
	if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: "withdraw", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "safe_narrowing_range"}}}); len(checks) != 0 {
		t.Fatal("correct withdrawal rejected", checks)
	}
	_, old := rangeSnapshot232(t, row, true)
	if len(factsFor(old).Numeric) != 0 || factsFor(old).PolicyVersion != "source-facts/1.5.0" {
		t.Fatal("original231 grammar changed")
	}
}
func TestV232EquivalentPureRangeFormsAndUnsafeControls(t *testing.T) {
	cases := []struct {
		name, condition string
		valid           bool
	}{
		{"old", "n<400||n>90000", true}, {"reordered", "n>90000||n<400", true}, {"literal_left", "90000<n||400>n", true}, {"mixed", "n>90000||400>n", true}, {"parentheses", "((90000<n))||((n<400))", true}, {"exclusive", "n>=90001||n<=399", true}, {"exclusive_reversed", "399>=n||90001<=n", true}, {"hex_plus", "n>0x15f90||n<+400", true},
		{"and", "n<400&&n>90000", false}, {"different_variable", "other<400||n>90000", false}, {"one_sided", "n<400||n<90000", false}, {"dynamic_bound", "n<400||n>limit", false}, {"side_effect", "n<400||n>getLimit()", false}, {"empty_domain", "n<90000||n>400", false}, {"inclusive_overflow", "n<=9223372036854775807||n>400", false}, {"arithmetic_bound", "n<200+200||n>90000", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t, factPrefix+`func record(raw string)any{n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};if `+tc.condition+`{return sdk.Error("range")};q:=int32(n);return store(strconv.FormatInt(int64(q),10))}`, "")
			s.numericGuardForms232 = true
			s.numericValueChange225 = true
			s.qualityFacts = nil
			facts := factsFor(s)
			if (len(facts.Numeric) == 1) != tc.valid {
				t.Fatal("grammar", tc.valid, string(JSON(facts)))
			}
			if tc.valid {
				n := facts.Numeric[0]
				if n.Min != 400 || n.Max != 90000 || n.evaluate("90000").Converted != "90000" {
					t.Fatal(n)
				}
			}
		})
	}
	for _, kind := range []string{"int8", "int16", "int32"} {
		t.Run("unsafe_after_cast_"+kind, func(t *testing.T) {
			s := fixture(t, factPrefix+`func record(raw string)any{n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};q:=`+kind+`(n);if q>120||q<1{return sdk.Error("range")};return store(strconv.FormatInt(int64(q),10))}`, "")
			s.numericGuardForms232 = true
			s.numericValueChange225 = true
			n := factsFor(s).Numeric[0]
			input := map[string]string{"int8": "257", "int16": "65537", "int32": "4294967297"}[kind]
			x := n.evaluate(input)
			if !x.Parsed || !x.Passes || x.Converted != "1" || n.RangeBeforeNarrow {
				t.Fatal("real bypass lost", x)
			}
		})
	}
	s := fixture(t, factPrefix+`func record(raw string)any{n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};if n>90000||n<400{return sdk.Error("range")};q:=int16(n);return store(strconv.FormatInt(int64(q),10))}`, "")
	s.numericGuardForms232 = true
	s.numericValueChange225 = true
	n := factsFor(s).Numeric[0]
	f := Finding{Category: "CM-G05", Evidence: n.Evidence}
	if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{valueChangeClaim225(n, "40000")}}); len(checks) != 0 {
		t.Fatal("real admitted value change lost", checks)
	}
}
func TestV232SameRunCapturedBadReplyRefusedAndSafeClaimWithdrawal(t *testing.T) {
	row := capturedRange232(t)[1]
	for _, mode := range []string{"bad_repeated", "correct_withdrawal", "legacy231", "repair_disabled"} {
		t.Run(mode, func(t *testing.T) {
			legacy := mode == "legacy231"
			dir, s := rangeSnapshot232(t, row, legacy)
			calls := 0
			caller := func(ctx context.Context, cfg ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("extra request")
				}
				raw := row.Report.Quality.Calls[calls-1].RawOutput
				if calls == 3 && mode == "correct_withdrawal" {
					n := factsFor(s).Numeric[0]
					raw = string(JSON(ReviewOutput{Decisions: []ReviewDecision{{ID: "candidate-0001", Disposition: "withdraw", Basis: "源码原始范围400至90000位于int32可表示范围内，转换不改变数值；ParseInt错误和SDK错误已检查。", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "safe_narrowing_range"}}}}}))
				}
				// Simulated transport binds the CURRENT input bytes, not the old request.
				// Binding recovery must remain ineligible without this host observation.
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
			report, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "range232", Mode: "audit", Model: qualityTestConfig(), LegacyNumericGuardFormsForEvaluation: legacy, DisableReviewRepairForEvaluation: mode == "repair_disabled"}, caller)
			want := "PARTIAL"
			count := 3
			if mode == "correct_withdrawal" || legacy {
				want = "COMPLETE"
			}
			if mode == "repair_disabled" {
				count = 2
			}
			if e != nil || calls != count || report.Quality.Execution != want {
				t.Fatal("execution/budget", mode, e, calls, report.Quality.Execution, string(JSON(report.Quality.Candidates)), string(JSON(report.Quality.ReviewRepair)), string(JSON(report.Diagnostics)))
			}
			if mode == "correct_withdrawal" && len(report.Findings) != 0 {
				t.Fatal("safe narrowing remains risk")
			}
			if legacy && len(report.Findings) != 1 {
				t.Fatal("original false-positive grade not preserved")
			}
			if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Gate != "REVIEW_REQUIRED" || report.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
			if mode == "bad_repeated" {
				trace := report.Quality.ReviewRepair
				if trace == nil || trace.Status != "STILL_UNRESOLVED" || trace.BindingRecovery197 == nil || trace.CallsAdded != 1 || !strings.Contains(trace.Error, "REQUIRED_SOURCE_CLAIM_MISSING:") {
					t.Fatal("missing source proof rejection", string(JSON(trace)))
				}
			}
		})
	}
}
