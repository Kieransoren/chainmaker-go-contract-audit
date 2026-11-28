package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSDKAnaphoraBoundConditions(t *testing.T) {
	s, r := preconditionEffectFixture(t)
	d := sourceSDKDependency216(s, r.Findings[0])
	if d == nil {
		t.Fatal("source dependency")
	}
	call := `chain.Instance.PutState("records",key,value)`
	good := `persist 调用 ` + call + ` 且该调用返回 err==nil，随后返回 chain.Success([]byte(value))。`
	tests := []struct {
		name, text string
		want       bool
	}{
		{"explicit-method", call + ` 返回 nil 错误。`, true},
		{"bound-err-nil", good, true},
		{"bound-return-nil", strings.Replace(good, "err==nil", "nil 错误", 1), true},
		{"space-separated", strings.Replace(good, "且该调用", "且 \t该调用", 1), true},
		{"error-branch-after", strings.Replace(good, "err==nil", "err==nil（若返回错误则走 chain.Error 分支，不返回 Success）", 1), true},
		{"prior-other-call-separated", `先调用 chain.Instance.GetArgs()，` + good, true},
		{"wrong-alias", strings.Replace(good, "chain.Instance.PutState", "other.Instance.PutState", 1), false},
		{"wrong-key", strings.Replace(good, `,key,`, `,otherKey,`, 1), false},
		{"wrong-value", strings.Replace(good, `,value)`, `,otherValue)`, 1), false},
		{"wrong-namespace", strings.Replace(good, `"records"`, `"other"`, 1), false},
		{"wrong-method", strings.Replace(good, "PutState", "GetState", 1), false},
		{"empty-call", strings.Replace(good, call, `chain.Instance.PutState()`, 1), false},
		{"bare-call", strings.Replace(good, "chain.Instance.PutState", "PutState", 1), false},
		{"intervening-call", strings.Replace(good, "且该调用", `然后 chain.Instance.GetArgs() 且该调用`, 1), false},
		{"cross-sentence", strings.Replace(good, "且该调用", "。且该调用", 1), false},
		{"cross-newline", strings.Replace(good, "且该调用", "\n且该调用", 1), false},
		{"alternative", strings.Replace(good, "且该调用", "或该调用", 1), false},
		{"preceding-alternative", `可能选择其他路径或 ` + good, false},
		{"ambiguous-list", call + `、` + good, false},
		{"uncertain-call", `可能 ` + good, false},
		{"negated-call", `不要求 ` + good, false},
		{"not-necessary-call", `不必 ` + good, false},
		{"never-performed-call", `未曾 ` + good, false},
		{"will-not-call", `不会 ` + good, false},
		{"not-yet-confirmed-call", `尚未确认 ` + good, false},
		{"no-proof-call", `尚无证据表明 ` + good, false},
		{"english-not", `does not ` + good, false},
		{"english-maybe", `may ` + good, false},
		{"unsupported-complex-negative-clause", `old 非空时 ` + good, false},
		{"uncertain-outcome", strings.Replace(good, "该调用返回", "该调用可能返回", 1), false},
		{"denied-outcome", strings.Replace(good, "err==nil", "err!=nil", 1), false},
		{"not-necessary", good + `该调用返回 nil 不是必要前提。`, false},
		{"post-denial", strings.Replace(good, "err==nil", "err==nil不是必要前提", 1), false},
		{"quoted-claim", `“` + good + `”缺乏证据。`, false},
		{"ascii-quoted", `"` + good + `"`, false},
		{"inside-argument", `fmt.Sprintf("` + strings.ReplaceAll(good, `"`, `\"`) + `")`, false},
		{"no-antecedent", `该调用返回 nil 错误。`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			normalized, ok := normalizedSDKPathProse222(tc.text, *d)
			positive, denied := sourceSDKSuccessSpecified216(tc.text, *d)
			if !ok || len(normalized) != len(tc.text) {
				t.Fatal("normalization bounds")
			}
			if (positive && !denied) != tc.want {
				t.Fatalf("positive=%v denied=%v want=%v normalized=%q", positive, denied, tc.want, normalized)
			}
		})
	}
}

func recordedSDKAnaphoraCalls(t *testing.T, block string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sdk-anaphora", block+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Tasks []struct {
			ID     string `json:"case_id"`
			Report struct {
				Source  string `json:"source_digest"`
				Quality struct {
					Calls []struct {
						Raw string `json:"raw_output"`
					} `json:"calls"`
				} `json:"quality"`
			} `json:"report"`
		} `json:"tasks"`
	}
	if json.Unmarshal(raw, &r) != nil {
		t.Fatal("fixture decode")
	}
	s, _ := preconditionEffectFixture(t)
	for _, task := range r.Tasks {
		if task.ID == "3ce93904b17c" {
			if task.Report.Source != s.Digest {
				t.Fatal("source mismatch")
			}
			out := []string{}
			for _, c := range task.Report.Quality.Calls {
				out = append(out, c.Raw)
			}
			return out
		}
	}
	t.Fatal("case missing")
	return nil
}

func TestSDKAnaphoraRecordedUnifiedCorrection(t *testing.T) {
	for _, block := range []string{"block-03", "block-05"} {
		for _, bad := range []bool{false, true} {
			name := fmt.Sprintf("%s/wrong_alias_%v", block, bad)
			t.Run(name, func(t *testing.T) {
				raw := recordedSDKAnaphoraCalls(t, block)
				calls := 0
				expected := ""
				caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
					index := calls
					calls++
					if index >= len(raw) {
						return Usage{}, fmt.Errorf("UNEXPECTED_EXTRA_CALL")
					}
					text := raw[index]
					if index > 0 {
						var review ReviewOutput
						if json.Unmarshal([]byte(text), &review) != nil {
							t.Fatal("review")
						}
						for i := range review.Decisions {
							d := &review.Decisions[i]
							if d.Patch != nil && d.Patch.Preconditions != nil {
								pre := *d.Patch.Preconditions
								if bad {
									pre = strings.Replace(pre, "chain.Instance.PutState", "other.Instance.PutState", 1)
								}
								d.Patch.Preconditions = &pre
								expected = pre
							}
						}
						text = string(JSON(review))
					}
					if err := json.Unmarshal([]byte(text), output); err != nil {
						return Usage{}, err
					}
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
				}
				store := Store{Root: t.TempDir()}
				r, err := runUnified(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: name, Mode: "audit", Model: qualityTestConfig()}, caller)
				if err != nil || r.Quality == nil || len(r.Findings) != 1 {
					t.Fatal("unified entry", err)
				}
				if bad {
					if r.Quality.Execution != "PARTIAL" || r.Findings[0].Preconditions == expected {
						t.Fatal("wrong alias adopted")
					}
				} else if block == "block-03" {
					// This recorded suggestion has an unhandled call-removal
					// alternative. The SDK condition repair alone cannot approve
					// the entire finding. Preserve the original response tape.
					if r.Quality.Execution != "PARTIAL" || calls != 3 || !strings.Contains(string(JSON(r.Quality)), "SOURCE_ADVICE_DELETED_GLOBAL_REFERENCES_UNRESOLVED") {
						t.Fatal("known incomplete advice alternative not retained as unresolved")
					}
				} else {
					if r.Findings[0].Preconditions != expected || r.Quality.Execution != "COMPLETE" || calls != 2 {
						t.Fatalf("repair not applied: calls=%d execution=%s final=%q proposed=%q quality=%s", calls, r.Quality.Execution, r.Findings[0].Preconditions, expected, JSON(r.Quality))
					}
				}
				loaded, _, err := store.Load(r.ID)
				if err != nil || loaded.Quality.SourceExecuted || loaded.Quality.Semantics != "UNREVIEWED" || loaded.Quality.FixVerification != "NOT_TESTED" || loaded.Gate != "REVIEW_REQUIRED" {
					t.Fatal("persisted semantic boundary", err)
				}
				t.Logf("recorded_calls=%d real_provider_requests=0 execution=%s source_executed=false", calls, loaded.Quality.Execution)
			})
		}
	}
}
