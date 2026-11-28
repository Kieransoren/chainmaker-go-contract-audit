package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type capturedRejectedList223 struct {
	CaseID       string                                  `json:"case_id"`
	SourceDigest string                                  `json:"source_digest"`
	SourceFiles  []struct{ Path, SHA256, Source string } `json:"source_files"`
	Report       Report                                  `json:"report"`
	Discovery    ModelOutput                             `json:"discovery"`
	Review       ReviewOutput                            `json:"review"`
}

func capturedRejectedLists223(t *testing.T) []capturedRejectedList223 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v223/rejected-lists.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []capturedRejectedList223
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("captured fixture shape")
	}
	return rows
}
func materializeRejectedSource223(t *testing.T, row capturedRejectedList223) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	for _, file := range row.SourceFiles {
		if !SafeRelative(file.Path) || Hash([]byte(file.Source)) != file.SHA256 {
			t.Fatal("source fixture pin", file.Path)
		}
		path := filepath.Join(dir, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(file.Source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil || s.Digest != row.SourceDigest {
		t.Fatal("captured source changed", err, s.Digest, row.SourceDigest)
	}
	return dir, currentSnapshot207(t, s)
}

func TestV223CapturedNegativeListsPreserveSourceCheckedWithdrawal(t *testing.T) {
	for _, row := range capturedRejectedLists223(t) {
		t.Run(row.CaseID, func(t *testing.T) {
			_, s := materializeRejectedSource223(t, row)
			if len(row.Report.Quality.Candidates) != 1 || len(row.Review.Decisions) != 1 {
				t.Fatal("captured candidate shape")
			}
			c := row.Report.Quality.Candidates[0]
			for _, modern := range []bool{false, true} {
				s.rejectedExampleScope223 = modern
				checked, err := applyReview(s, []CandidateRecord{c}, row.Review, sdkReference(s))
				if err != nil || len(checked) != 1 {
					t.Fatal(err)
				}
				want := "unresolved"
				if modern {
					want = "withdraw"
				}
				if checked[0].Disposition != want {
					t.Fatalf("modern=%t want=%s got=%s", modern, want, JSON(checked))
				}
				if modern && len(checked[0].Checks) != 0 {
					t.Fatal("source-correct review still rejected", checked[0].Checks)
				}
				if !modern && !strings.Contains(strings.Join(checked[0].Checks, ","), "NUMERIC_TRIGGER_EXAMPLE_REJECTED:") {
					t.Fatal("legacy failure not reproduced")
				}
				if string(JSON(checked[0].Original)) != string(JSON(c.Original)) {
					t.Fatal("original was rewritten")
				}
			}
		})
	}
}

func TestV223NegativeListScopeRecomputesEachInputAndField(t *testing.T) {
	valid := []string{
		"超出范围的输入（如 256、346、384）在窄化前已被拒绝，不构成绕过。",
		"所有会触发回绕的样例（如 65536、70536、98304）都因 n>120 被范围守卫拒绝，属于被拒绝输入而非绕过。",
		"其他输入(如 256,346)在转换前已被范围检查拒绝，不能构成绕过。",
	}
	for _, field := range []string{"reason", "preconditions", "suggestion"} {
		for _, text := range valid {
			t.Run(field+text, func(t *testing.T) {
				s, f, _ := numericFactFixture(t, "int8", true)
				s.contentPolarity205 = true
				s.rejectedExampleScope223 = true
				f.Reason, f.Preconditions, f.Suggestion = "当前范围内窄化无损。", "", ""
				switch field {
				case "reason":
					f.Reason = text
				case "preconditions":
					f.Preconditions = text
				case "suggestion":
					f.Suggestion = text
				}
				if checks := factualChecks(s, f); len(checks) != 0 {
					t.Fatal(checks)
				}
			})
		}
	}
	bad := []string{
		"合法输入（如 1、2）在窄化前已被拒绝，不构成绕过。",
		"如 256、346 可以通过。其他样例被拒绝，不构成绕过。",
		"不能说输入（如 256、346）在窄化前已被拒绝，不构成绕过。",
		"输入（如 256、346）在窄化前已被拒绝，不构成绕过，但仍能通过。",
		"输入（如 256、346）在窄化前已被拒绝，不构成绕过。另一个输入如 384 可以通过。",
		"输入（如 346）在窄化前已被拒绝，不构成绕过。int8(346)→91。",
	}
	for _, text := range bad {
		t.Run(text, func(t *testing.T) {
			s, f, _ := numericFactFixture(t, "int8", true)
			s.contentPolarity205 = true
			s.rejectedExampleScope223 = true
			f.Reason = text
			if checks := factualChecks(s, f); len(checks) == 0 {
				t.Fatal("unsupported assertion passed")
			}
		})
	}
	for _, kind := range []string{"int8", "int16", "int32"} {
		t.Run(kind+"source_admitted_bypass_is_not_rejected", func(t *testing.T) {
			s, f, _ := numericFactFixture(t, kind, false)
			s.contentPolarity205 = true
			s.rejectedExampleScope223 = true
			input := map[string]string{"int8": "257", "int16": "65537", "int32": "4294967297"}[kind]
			f.Reason = "越界输入（如 " + input + "）在窄化前已被拒绝，不构成绕过。"
			if checks := strings.Join(factualChecks(s, f), ","); !strings.Contains(checks, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:"+input) {
				t.Fatal("real bypass hidden by negative prose", checks)
			}
		})
	}
}

func TestV223CapturedWholeRunKeepsRawAndSemanticGates(t *testing.T) {
	for _, row := range capturedRejectedLists223(t) {
		for _, legacy := range []bool{true, false} {
			t.Run(row.CaseID+map[bool]string{true: "_legacy222", false: "_current223"}[legacy], func(t *testing.T) {
				dir, _ := materializeRejectedSource223(t, row)
				calls := 0
				caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, output interface{}) (Usage, error) {
					calls++
					if prompt == discoveryContract {
						if err := json.Unmarshal(JSON(row.Discovery), output); err != nil {
							t.Fatal(err)
						}
					} else {
						if err := json.Unmarshal(JSON(row.Review), output); err != nil {
							t.Fatal(err)
						}
					}
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
				}
				r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyRejectedExampleScopeForEvaluation: legacy}, caller)
				want := "COMPLETE"
				if legacy {
					want = "PARTIAL"
				}
				if err != nil || r.Quality == nil || r.Quality.Execution != want || calls != 2 {
					t.Fatalf("legacy=%t calls=%d error=%v report=%s", legacy, calls, err, JSON(r))
				}
				if !legacy && len(r.Findings) != 0 {
					t.Fatal("source-safe candidate not withdrawn")
				}
				if len(r.Quality.Calls) != 2 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
					t.Fatal("replay widened approval/execution")
				}
			})
		}
	}
}
