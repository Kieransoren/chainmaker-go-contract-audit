package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestF9AdviceRecordedResponse(t *testing.T) {
	fixture := os.Getenv("AUDIT_F9_ADVICE_FIXTURE")
	if fixture == "" {
		t.Skip("requires exact frozen native F9 source and response fixture")
	}
	cases := []struct{ folder, wantCheck, secondCheck string }{
		{"web-0cb214963d01-before", "SOURCE_ADVICE_ENVIRONMENT_IMPORT_CLEANUP_UNSPECIFIED", "SOURCE_ENV_INPUT_PRESENCE_UNPROVEN"},
		{"cli-95bf1d724f08-before", "BUSINESS_MARKER_READ_WRITE_ERROR_ORDER_AMBIGUOUS", ""},
		{"web-0cb214963d01-after", "", ""},
		{"cli-95bf1d724f08-after", "", ""},
		{"web-a14d7cbaa245-before", "", ""},
		{"web-a14d7cbaa245-after", "", ""},
		{"cli-de5d2fcec0f5-before", "", ""},
		{"cli-de5d2fcec0f5-after", "", ""},
	}
	for _, row := range cases {
		t.Run(row.folder, func(t *testing.T) {
			path := filepath.Join(fixture, row.folder)
			raw, err := os.ReadFile(filepath.Join(path, "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			var prior Report
			if err := json.Unmarshal(raw, &prior); err != nil || prior.Quality == nil || prior.Quality.Execution != "COMPLETE" {
				t.Fatalf("invalid archived original: %v", err)
			}
			calls := prior.Quality.Calls
			for _, repair := range []bool{false, true} {
				if repair && row.wantCheck == "" {
					continue
				}
				name := "unchanged_responses"
				if repair {
					name = "field_repair"
				}
				t.Run(name, func(t *testing.T) {
					n := 0
					caller := func(_ context.Context, _ ModelConfig, _ string, data interface{}, out interface{}) (Usage, error) {
						i := n
						n++
						if i < len(calls) {
							return Usage{Requests: 1, CostKnownUSD: true}, json.Unmarshal([]byte(calls[i].RawOutput), out)
						}
						if i != len(calls) || !repair {
							return Usage{}, errors.New("no recorded response for the rejected field")
						}
						input := data.(map[string]interface{})
						switch typed := out.(type) {
						case *ReviewOutput:
							if row.secondCheck == "" {
								t.Fatal("unexpected candidate repair for business advice")
							}
							if err := json.Unmarshal([]byte(calls[len(calls)-1].RawOutput), typed); err != nil {
								t.Fatal(err)
							}
							if len(typed.Decisions) != 1 {
								t.Fatal("review decisions drifted")
							}
							d := &typed.Decisions[0]
							d.Disposition = "revise"
							preconditions := "调用 record，环境值非空时才走添加前缀的分支。缺失的 args 键在字符串转换后为空，SDK 的写入必须返回 nil 才会返回 Success。"
							suggestion := "删除 os.Getenv 调用和前缀拼接逻辑，移除未使用的 os 导入。原样保存 body，保留 PutState 错误检查和原有成功响应。"
							reason := "os.Getenv 返回非空时会改变传给 PutState 的 payload 参数。空值保留 body；源码成功响应仍要求写入返回的错误为 nil。未观测真实链状态。"
							d.Basis = "源码能核对环境数据到写请求参数及响应分支的传递。实际交易提交仍未知。"
							d.Patch = &ReviewPatch{Reason: &reason, Preconditions: &preconditions, Suggestion: &suggestion}
						case *BusinessFieldRepairOutput229:
							plan, ok := input["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
							if !ok || len(plan.Items) != 1 || len(plan.Items[0].Targets) != 1 {
								t.Fatal("business field plan is not limited to the failed advice")
							}
							item, ids := plan.Items[0], plan.Items[0].CopyExactIdentifiers
							if item.Targets[0].Field != "suggestion" {
								t.Fatal("wrong field selected")
							}
							*typed = BusinessFieldRepairOutput229{SourceDigest: plan.SourceDigest,
								PlanDigest: input["business_field_repair_plan_sha256229"].(string),
								Corrections: []BusinessFieldCorrection229{{
									CheckID: item.CheckID, OriginalDecisionDigest: item.OriginalDecisionDigest,
									Disposition: item.SourceSupportedDisposition, EvidenceIDs: ids.EvidenceIDs,
									CauseIDs: ids.CauseIDs, RepairActions: ids.RepairActions,
									Edits: []BusinessFieldEdit229{{Field: "suggestion", OriginalTextDigest: item.Targets[0].OriginalTextDigest,
										Replacement: "将标记的读写键都绑定到已声明的标识。先检查 GetState 读取错误，再在重复时拒绝。随后按原有顺序执行两次 PutState，每次调用返回后分别检查错误，写入内容和返回值保持原样。"}},
								}}}
						default:
							t.Fatalf("unexpected repaired response type %T", out)
						}
						return Usage{Requests: 1, CostKnownUSD: true}, nil
					}
					report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
						Request{Project: "f9-advice-replay", Path: filepath.Join(path, "source"), Mode: "audit", Model: qualityTestConfig()}, caller)
					if err != nil || report.Quality == nil || report.Quality.SourceExecuted || report.SourceDigest != prior.SourceDigest {
						t.Fatalf("bound replay failed: %v", err)
					}
					if row.wantCheck != "" && !repair {
						all := string(JSON(report.Quality))
						if report.Quality.Execution != "PARTIAL" || !strings.Contains(all, row.wantCheck) ||
							(row.secondCheck != "" && !strings.Contains(all, row.secondCheck)) || n != len(calls)+1 {
							t.Fatalf("bad advice passed or wrong repair routing: %s (%d calls)", report.Quality.Execution, n)
						}
						return
					}
					expectedCalls := len(calls)
					if repair {
						expectedCalls++
					}
					labels := func(r Report) []string {
						var out []string
						for _, f := range r.Findings {
							out = append(out, f.Category)
						}
						for _, b := range r.Quality.BusinessChecks {
							out = append(out, b.Status)
						}
						return out
					}
					if report.Quality.Execution != "COMPLETE" || n != expectedCalls ||
						!reflect.DeepEqual(labels(report), labels(prior)) {
						t.Fatalf("valid control or repaired text changed classification: %s, calls %d, labels %v", report.Quality.Execution, n, labels(report))
					}
				})
			}
		})
	}
}
