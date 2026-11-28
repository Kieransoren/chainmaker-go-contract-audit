package audit

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

func valueChangeFixture225(t *testing.T, kind string) (Snapshot, Finding, NumericTrace) {
	t.Helper()
	source := factPrefix + `func record(raw string)any{n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};if n<200||n>70000{return sdk.Error("range")};q:=` + kind + `(n);return store(strconv.FormatInt(int64(q),10))}`
	s := fixture(t, source, "")
	s.numericValueChange225 = true
	facts := factsFor(s)
	s.qualityFacts = facts
	if len(facts.Numeric) != 1 {
		t.Fatal("expected one real parsed trace", facts)
	}
	n := facts.Numeric[0]
	return s, Finding{Category: "CM-G05", Evidence: n.Evidence}, n
}

func valueChangeClaim225(n NumericTrace, input string) EvidenceClaim {
	r := n.evaluate(input)
	return EvidenceClaim{FactID: n.ID, Kind: "numeric_value_change", Input: input, Parsed: boolRef(r.Parsed), Converted: r.Converted, Passes: boolRef(r.Passes)}
}

func TestV225ValueChangeIsDistinctFromOutsideRangeBypass(t *testing.T) {
	s, f, n := valueChangeFixture225(t, "int16")
	for _, input := range []string{"32768", "37232", "65536", "65736", "69999", "70000", "00070000", "+70000"} {
		t.Run(input, func(t *testing.T) {
			c := valueChangeClaim225(n, input)
			d := ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{c}}
			if checks, status := verifyEvidenceClaims(s, f, d); len(checks) != 0 || status != "VERIFIED_WITHIN_SOURCE_SCOPE" {
				t.Fatal(checks, status)
			}
			d.Claims[0].Kind = "numeric_bypass"
			if checks, _ := verifyEvidenceClaims(s, f, d); !strings.Contains(strings.Join(checks, ","), "BYPASS_CLAIM_NOT_ESTABLISHED") {
				t.Fatal("admitted value change was relabeled a bypass", checks)
			}
			d.Claims[0] = c
			s.numericValueChange225 = false
			if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) == 0 {
				t.Fatal("original224 vocabulary accepted new kind")
			}
			s.numericValueChange225 = true
		})
	}
	old, oldFinding, oldTrace := numericFactFixture(t, "int8", false)
	old.numericValueChange225 = true
	d := ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{valueChangeClaim225(oldTrace, "257")}}
	if checks, _ := verifyEvidenceClaims(old, oldFinding, d); len(checks) == 0 {
		t.Fatal("outside input accepted as admitted value change")
	}
	d.Claims[0].Kind = "numeric_bypass"
	if checks, _ := verifyEvidenceClaims(old, oldFinding, d); len(checks) != 0 {
		t.Fatal("real old bypass broken", checks)
	}
}

func TestV225ValueChangeRejectsUnchangedRejectedAndForeignClaims(t *testing.T) {
	s, f, n := valueChangeFixture225(t, "int16")
	for _, input := range []string{"200", "32767", "199", "70001", "-1", "9223372036854775808", " 65536", "0x10000"} {
		t.Run(input, func(t *testing.T) {
			if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{valueChangeClaim225(n, input)}}); len(checks) == 0 {
				t.Fatal("non-witness accepted", input)
			}
		})
	}
	valid := valueChangeClaim225(n, "65536")
	for name, mutate := range map[string]func(*EvidenceClaim){
		"wrong value":      func(c *EvidenceClaim) { c.Converted = "65536" },
		"wrong parse":      func(c *EvidenceClaim) { c.Parsed = boolRef(false) },
		"missing parse":    func(c *EvidenceClaim) { c.Parsed = nil },
		"wrong guard":      func(c *EvidenceClaim) { c.Passes = boolRef(false) },
		"missing guard":    func(c *EvidenceClaim) { c.Passes = nil },
		"foreign fact":     func(c *EvidenceClaim) { c.FactID = "f_foreign" },
		"irrelevant order": func(c *EvidenceClaim) { c.Before = boolRef(true) },
	} {
		t.Run(name, func(t *testing.T) {
			c := valid
			mutate(&c)
			if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{c}}); len(checks) == 0 {
				t.Fatal("malformed/foreign claim accepted")
			}
		})
	}
	for _, disposition := range []string{"withdraw", "invalid"} {
		if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: disposition, Claims: []EvidenceClaim{valid}}); len(checks) == 0 {
			t.Fatal("value change justified invalid disposition", disposition)
		}
	}
	safe, safeFinding, safeTrace := valueChangeFixture225(t, "int32")
	if checks, _ := verifyEvidenceClaims(safe, safeFinding, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{valueChangeClaim225(safeTrace, "70000")}}); len(checks) == 0 {
		t.Fatal("safe int32 narrowing treated as value change")
	}
	bound := s
	bound.Digest = Hash([]byte("changed source or public policy"))
	bound.qualityFacts = nil
	if checks, _ := verifyEvidenceClaims(bound, f, ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{valid}}); len(checks) == 0 {
		t.Fatal("claim crossed source/policy digest")
	}
	if checks, _ := verifyEvidenceClaims(s, f, ReviewDecision{Disposition: "revise", Claims: []EvidenceClaim{valid, valid}}); !strings.Contains(strings.Join(checks, ","), "DUPLICATE_EVIDENCE_CLAIM") {
		t.Fatal("duplicate witness accepted", checks)
	}
}

func TestV225ValueChangeAgreesWithNativeInt16AcrossAdmittedRange(t *testing.T) {
	s, f, n := valueChangeFixture225(t, "int16")
	for v := int64(200); v <= 70000; v++ {
		input := strconv.FormatInt(v, 10)
		converted := strconv.FormatInt(int64(int16(v)), 10)
		d := ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "numeric_value_change", Input: input, Parsed: boolRef(true), Converted: converted, Passes: boolRef(true)}}}
		checks, _ := verifyEvidenceClaims(s, f, d)
		if (len(checks) == 0) != (int64(int16(v)) != v) {
			t.Fatal("mismatch with native typed cast", input, converted, checks)
		}
	}
}

func TestV225PromptVocabularyChangesOnlySupportedNumericContext(t *testing.T) {
	s, f, _ := valueChangeFixture225(t, "int16")
	for _, prompt := range []string{qualityReviewPrompt(true), qualityReviewPrompt(false)} {
		if strings.Count(prompt, numericClaimPolicy224) != 1 {
			t.Fatal("original224 prompt segment drift")
		}
		got := numericValueChangePrompt225(s, prompt)
		if strings.Contains(got, numericClaimPolicy224) || strings.Count(got, numericClaimPolicy225) != 1 {
			t.Fatal("new prompt kept contradictory mandatory bypass instruction")
		}
		if strings.Replace(got, numericClaimPolicy225, numericClaimPolicy224, 1) != prompt {
			t.Fatal("unrelated prompt changed")
		}
		legacy := s
		legacy.numericValueChange225 = false
		if numericValueChangePrompt225(legacy, prompt) != prompt {
			t.Fatal("original224 prompt bytes changed")
		}
	}
	if !strings.Contains(requiredClaimFacts(s, f)[0]["on_accept_or_revise"], "numeric_value_change") {
		t.Fatal("structured input omits new proof kind")
	}
	other := fixture(t, `package p;func unused(){}`, "")
	other.numericValueChange225 = true
	if numericValueChangePrompt225(other, reviewContract) != reviewContract {
		t.Fatal("non-numeric prompt needlessly changed")
	}
}

func TestV225ArithmeticProofDoesNotApproveWrongProse(t *testing.T) {
	s, f, n := valueChangeFixture225(t, "int16")
	f.Reason = "65536 回绕为 65536，因此数值改变并通过检查"
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "65536->0 changes the admitted value", Claims: []EvidenceClaim{valueChangeClaim225(n, "65536")}}
	out, err := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || out[0].ClaimsStatus != "VERIFIED_WITHIN_SOURCE_SCOPE" || out[0].Disposition != "unresolved" {
		t.Fatal("valid narrow arithmetic proof approved false mapping prose", err, out)
	}
}

func TestV225CapturedArithmeticNeedsExplicitNewKindNotSilentRelabel(t *testing.T) {
	raw, err := os.ReadFile("testdata/v225/admitted-value-change.json")
	var rows []capturedRejectedList223
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("preserved real response fixtures", err)
	}
	for _, row := range rows {
		for _, legacy := range []bool{true, false} {
			for _, adapted := range []bool{false, true} {
				name := row.CaseID + map[bool]string{true: "_original224", false: "_candidate225"}[legacy] + map[bool]string{true: "_SYNTHETIC_NEW_KIND", false: "_original_proposal"}[adapted]
				t.Run(name, func(t *testing.T) {
					dir, snapshot := materializeRejectedSource223(t, row)
					var review ReviewOutput
					if err := json.Unmarshal(JSON(row.Review), &review); err != nil {
						t.Fatal(err)
					}
					if adapted {
						for i := range review.Decisions {
							for j := range review.Decisions[i].Claims {
								if review.Decisions[i].Claims[j].Kind != "numeric_bypass" {
									t.Fatal("unexpected preserved claim type")
								}
								review.Decisions[i].Claims[j].Kind = "numeric_value_change"
							}
						}
					}
					calls := 0
					caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, output interface{}) (Usage, error) {
						calls++
						var value interface{}
						switch calls {
						case 1:
							if prompt != discoveryContract {
								t.Fatal("discovery prompt changed")
							}
							value = row.Discovery
						case 2:
							if strings.Contains(prompt, numericClaimPolicy225) == legacy || strings.Contains(prompt, numericClaimPolicy224) != legacy {
								t.Fatal("wrong prompt vocabulary for selected policy")
							}
							value = review
						default:
							t.Fatal("unexpected model retry", calls)
						}
						if err := json.Unmarshal(JSON(value), output); err != nil {
							t.Fatal(err)
						}
						return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
					}
					report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacySourceContractsForEvaluation: true, LegacyNumericValueChangeForEvaluation: legacy, DisableReviewRepairForEvaluation: true}, caller)
					want := "PARTIAL"
					if adapted && !legacy {
						want = "COMPLETE"
					}
					if err != nil || report.Quality.Execution != want || calls != 2 || len(report.Quality.Calls) != 2 {
						t.Fatalf("want=%s calls=%d err=%v report=%s", want, calls, err, JSON(report))
					}
					if len(report.Findings) != 1 || report.Findings[0].Category != "CM-G05" || report.Findings[0].Reason != row.Report.Findings[0].Reason || report.Findings[0].Suggestion != row.Report.Findings[0].Suggestion || report.Findings[0].Preconditions != row.Report.Findings[0].Preconditions {
						t.Fatal("risk or original source-specific prose changed")
					}
					snapshot.sourceContracts233 = false // Preserve the explicit224/225 prompt-policy comparison.
					snapshot.numericValueChange225 = !legacy
					wantDigest := Hash([]byte(discoveryContract + "\n" + numericValueChangePrompt225(snapshot, reviewContract) + "\n" + noBusinessReviewContract))
					if report.PromptDigest != wantDigest {
						t.Fatal("report prompt digest does not bind selected vocabulary")
					}
					if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Quality.SourceExecuted || report.Gate != "REVIEW_REQUIRED" {
						t.Fatal("local arithmetic check widened advice/source-execution approval")
					}
				})
			}
		}
	}
}
