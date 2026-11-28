package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func capturedRejectedMapping243(t *testing.T) capturedRejectedList223 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v243/rejected-mapping.json")
	if err != nil {
		t.Fatal(err)
	}
	var row capturedRejectedList223
	if err := json.Unmarshal(raw, &row); err != nil || row.CaseID != "43c278e19035" {
		t.Fatal("captured mapping fixture", err)
	}
	return row
}

func TestV243CapturedSafeWithdrawal(t *testing.T) {
	row := capturedRejectedMapping243(t)
	_, s := materializeRejectedSource223(t, row)
	c := row.Report.Quality.Candidates[0]
	checked, err := applyReview(s, []CandidateRecord{c}, row.Review, sdkReference(s))
	if err != nil || len(checked) != 1 {
		t.Fatal(err)
	}
	if checked[0].Disposition != "withdraw" || len(checked[0].Checks) != 0 {
		t.Fatalf("correct mapped rejection still blocked: %s", JSON(checked))
	}
	if string(JSON(checked[0].Original)) != string(JSON(c.Original)) {
		t.Fatal("original changed")
	}
	s.rejectedMappingScope243 = false
	old, err := applyReview(s, []CandidateRecord{c}, row.Review, sdkReference(s))
	if err != nil || old[0].Disposition != "unresolved" || !strings.Contains(strings.Join(old[0].Checks, ","), "NUMERIC_TRIGGER_EXAMPLE_REJECTED:4294967696") {
		t.Fatal("prior v242 failure not retained", err, JSON(old))
	}
}

func TestV243WholeRunReplayRetainsProofAndApprovalBoundaries(t *testing.T) {
	row := capturedRejectedMapping243(t)
	for _, legacy := range []bool{true, false} {
		t.Run(map[bool]string{true: "v242", false: "v243"}[legacy], func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, output interface{}) (Usage, error) {
				calls++
				value := interface{}(row.Review)
				if prompt == discoveryContract {
					value = row.Discovery
				}
				if err := json.Unmarshal(JSON(value), output); err != nil {
					t.Fatal(err)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyRejectedMappingScopeForEvaluation: legacy}, caller)
			want := "COMPLETE"
			if legacy {
				want = "PARTIAL"
			}
			if err != nil || r.Quality == nil || r.Quality.Execution != want || calls != 2 {
				t.Fatalf("legacy=%t calls=%d err=%v report=%s", legacy, calls, err, JSON(r))
			}
			if !legacy && len(r.Findings) != 0 {
				t.Fatal("safe candidate not withdrawn")
			}
			if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("replay widened execution or semantic approval")
			}
		})
	}
	_, s := materializeRejectedSource223(t, row)
	for _, variant := range []string{"missing_proof", "foreign_fact", "wrong_claim_kind", "contradictory_mapping"} {
		t.Run(variant, func(t *testing.T) {
			var review ReviewOutput
			if err := json.Unmarshal(JSON(row.Review), &review); err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "missing_proof":
				review.Decisions[0].Claims = nil
			case "foreign_fact":
				review.Decisions[0].Claims[0].FactID = "f_foreign"
			case "wrong_claim_kind":
				review.Decisions[0].Claims[0].Kind = "numeric_bypass"
			case "contradictory_mapping":
				review.Decisions[0].Basis = strings.Replace(review.Decisions[0].Basis, "4294967696→400", "4294967696→401", 1)
			}
			checked, err := applyReview(s, []CandidateRecord{row.Report.Quality.Candidates[0]}, review, sdkReference(s))
			if err != nil || checked[0].Disposition != "unresolved" || len(checked[0].Checks) == 0 {
				t.Fatal("unsupported withdrawal accepted", err, JSON(checked))
			}
		})
	}
}

func TestV243MappedScopeAllFieldsAndNegativeControls(t *testing.T) {
	valid := []string{
		"源码中的样例（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"其他输入(例如 256->0,346->90)都 passes_parse_and_range_guards=false，属于被范围校验拒绝的输入，不能构成绕过。",
	}
	bad := []string{
		"输入（如 256→0、346→91）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"输入（如 256→0、1→1）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"输入（如 1→1、256→0）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"不能说输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"可能输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过，但仍然可以通过。",
		"如 384→-128 可以通过。输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
		"输入（如 256→0、346→90）均 passes_parse_and_range_guards=true，属于被范围检查拒绝的输入，不构成绕过。",
		"输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。另一个输入如 384 可以通过。",
		"输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。int8(346)→91。",
		"输入（如 256→0、346→90）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。另一个输入如 1 可以绕过。",
		"输入（如 256→0、9223372036854775808→0）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。",
	}
	for _, field := range []string{"reason", "preconditions", "suggestion"} {
		for _, item := range []struct {
			name     string
			texts    []string
			wantGood bool
		}{{"valid", valid, true}, {"invalid", bad, false}} {
			for _, text := range item.texts {
				t.Run(field+"/"+item.name+"/"+text, func(t *testing.T) {
					s, f, _ := numericFactFixture(t, "int8", true)
					s = currentSnapshot207(t, s)
					f.Reason, f.Preconditions, f.Suggestion = "当前范围内窄化无损。", "", ""
					switch field {
					case "reason":
						f.Reason = text
					case "preconditions":
						f.Preconditions = text
					case "suggestion":
						f.Suggestion = text
					}
					checks := factualChecks(s, f)
					if (len(checks) == 0) != item.wantGood {
						t.Fatalf("good=%t checks=%v", item.wantGood, checks)
					}
				})
			}
		}
	}
	for _, kind := range []string{"int8", "int16", "int32"} {
		t.Run("real_bypass/"+kind, func(t *testing.T) {
			s, f, _ := numericFactFixture(t, kind, false)
			s = currentSnapshot207(t, s)
			input := map[string]string{"int8": "257", "int16": "65537", "int32": "4294967297"}[kind]
			f.Reason = "输入（如 " + input + "→1）均 passes_parse_and_range_guards=false，属于被范围检查拒绝的输入，不构成绕过。"
			if checks := strings.Join(factualChecks(s, f), ","); !strings.Contains(checks, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:"+input) {
				t.Fatal("actual source-admitted bypass hidden", checks)
			}
		})
	}
}
