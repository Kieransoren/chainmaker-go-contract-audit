package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type capturedForwardCriticism224 struct {
	capturedRejectedList223
	Repair ReviewOutput `json:"repair"`
}

func capturedForward224(t *testing.T) capturedForwardCriticism224 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v224/forwarding-criticism.json")
	var row capturedForwardCriticism224
	if err != nil || json.Unmarshal(raw, &row) != nil || row.CaseID != "b49924a0a46b" || len(row.Review.Decisions) != 1 || len(row.Repair.Decisions) != 1 || row.Review.Decisions[0].Patch == nil || row.Review.Decisions[0].Patch.Suggestion == nil {
		t.Fatal("captured forwarding review", err)
	}
	return row
}

func TestV224CapturedSourceCorrectLocationReviews(t *testing.T) {
	row := capturedForward224(t)
	_, s := materializeRejectedSource223(t, row.capturedRejectedList223)
	for name, review := range map[string]ReviewOutput{"first": row.Review, "repair": row.Repair} {
		for _, modern := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "_original223", true: "_candidate224"}[modern], func(t *testing.T) {
				s.forwardingCriticism224 = modern
				original := row.Report.Quality.Candidates[0]
				checked, err := applyReview(s, []CandidateRecord{original}, review, sdkReference(s))
				if err != nil || len(checked) != 1 {
					t.Fatal(err)
				}
				want := "unresolved"
				if modern {
					want = "revise"
				}
				if checked[0].Disposition != want {
					t.Fatalf("modern=%t expected=%s got=%s", modern, want, JSON(checked))
				}
				if modern && len(checked[0].Checks) != 0 {
					t.Fatal("source-correct correction still rejected", checked[0].Checks)
				}
				if !modern && !strings.Contains(strings.Join(checked[0].Checks, ","), "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE") {
					t.Fatal("original223 failure not reproduced")
				}
				if string(JSON(checked[0].Original)) != string(JSON(original.Original)) {
					t.Fatal("original candidate changed")
				}
			})
		}
	}
}

func TestV224EveryFieldAndLaterFalseAssertions(t *testing.T) {
	row := capturedForward224(t)
	_, s := materializeRejectedSource223(t, row.capturedRejectedList223)
	s.forwardingCriticism224 = true
	valid := row.Review.Decisions[0].Basis
	bad := []string{
		strings.Replace(valid, "原 suggestion 声称", "别人声称", 1),
		strings.Replace(valid, "原 suggestion 声称", "不能说原 suggestion 声称", 1),
		strings.Replace(valid, "调用方 commit 的 if", "调用方 foreign 的 if", 1),
		strings.Replace(valid, "writeEntry 只是单条 return 转发", "writeEntry 内部检查并转发", 1),
		strings.Replace(valid, "failure!=nil{return", "failure==nil{return", 1),
		valid + "但 writeEntry 中已经检查 PutState 错误。",
		valid + "原 suggestion 声称“writeEntry 中已经检查 PutState 错误”。",
	}
	for _, field := range []string{"reason", "preconditions", "suggestion", "basis"} {
		for index, text := range append([]string{valid, row.Repair.Decisions[0].Basis}, bad...) {
			t.Run(field+"/"+string(rune('a'+index)), func(t *testing.T) {
				if index >= 2 && text == valid {
					t.Fatal("adversarial fixture mutation did not apply", index)
				}
				f := row.Report.Quality.Candidates[0].Draft
				// Remove the old bad suggestion so this field's occurrence is
				// judged independently of the original rejected occurrence.
				f.Suggestion = *row.Review.Decisions[0].Patch.Suggestion
				basis := ""
				switch field {
				case "reason":
					f.Reason = text
				case "preconditions":
					f.Preconditions = text
				case "suggestion":
					f.Suggestion = text
				case "basis":
					basis = text
				}
				got := hasExplanationCheck189(reviewBoundFieldFailures(s, f, basis), "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE")
				if got != (index >= 2) {
					t.Fatalf("field=%s index=%d wrong location gate: %t", field, index, got)
				}
			})
		}
	}
}

func TestV224WrongSourceEvidenceCannotLicenseCriticism(t *testing.T) {
	row := capturedForward224(t)
	_, s := materializeRejectedSource223(t, row.capturedRejectedList223)
	s.forwardingCriticism224 = true
	f := row.Report.Quality.Candidates[0].Draft
	flows := writeErrorForwardFacts(s, f)
	if len(flows) != 1 {
		t.Fatal("unique forwarding source expected")
	}
	text := strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(row.Review.Decisions[0].Basis)
	phrase := "writeEntry中PutState的错误检查"
	start := strings.Index(text, phrase)
	if start < 0 || !sourceForwardingCriticism224(s, text, start, start+len(phrase), flows[0]) {
		t.Fatal("known source correction not located")
	}
	for _, variant := range []string{"digest", "helper_quote", "caller_quote"} {
		t.Run(variant, func(t *testing.T) {
			fact := flows[0]
			switch variant {
			case "digest":
				fact.SourceDigest = strings.Repeat("0", 64)
			case "helper_quote":
				fact.HelperReturn.Quote += "not source"
			case "caller_quote":
				fact.CallerCheck.Quote += "not source"
			}
			if sourceForwardingCriticism224(s, text, start, start+len(phrase), fact) {
				t.Fatal("foreign source evidence licensed a correction")
			}
		})
	}
}

func TestV224WholeRunAvoidsUnnecessaryReviewRepair(t *testing.T) {
	row := capturedForward224(t)
	for _, legacy := range []bool{true, false} {
		t.Run(map[bool]string{true: "original223", false: "candidate224"}[legacy], func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row.capturedRejectedList223)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, output interface{}) (Usage, error) {
				calls++
				var value interface{}
				switch calls {
				case 1:
					value = row.Discovery
				case 2:
					value = row.Review
				case 3:
					value = row.Repair
				default:
					t.Fatal("unbounded injected calls")
				}
				if err := json.Unmarshal(JSON(value), output); err != nil {
					t.Fatal(err)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyForwardingCriticismForEvaluation: legacy}, caller)
			want, expectedCalls := "COMPLETE", 2
			if legacy {
				want, expectedCalls = "PARTIAL", 3
			}
			if err != nil || report.Quality.Execution != want || calls != expectedCalls {
				t.Fatalf("legacy=%t calls=%d error=%v report=%s", legacy, calls, err, JSON(report))
			}
			if !legacy && (len(report.Findings) != 1 || report.Findings[0].Category != "CM-G03" || !strings.Contains(report.Findings[0].Suggestion, "调用方 commit") || report.Quality.ReviewRepair != nil) {
				t.Fatal("correct risk/suggestion not retained without repair", JSON(report))
			}
			if report.Quality.SourceExecuted || report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("offline gate widened approval or execution")
			}
		})
	}
}
