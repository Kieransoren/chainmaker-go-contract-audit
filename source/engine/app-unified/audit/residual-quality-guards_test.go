package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResidualBusinessProof(t *testing.T) {
	root := os.Getenv("AUDIT_RESIDUAL_CORPUS")
	live := os.Getenv("AUDIT_RESIDUAL_LIVE")
	if root == "" || live == "" {
		t.Skip("requires frozen development sources and replies")
	}
	id := "e9cd1ddfd169"
	base, err := SnapshotDir(filepath.Join(root, id))
	if err != nil {
		t.Fatal(err)
	}
	_, review := premiseArchivedCalls(t, filepath.Join(live, "02-candidate", "attempt", "results.json"), id)
	var response ReviewOutput
	if json.Unmarshal([]byte(review), &response) != nil || len(response.BusinessDecisions) != 1 {
		t.Fatal("recorded business review shape changed")
	}
	for _, test := range []struct {
		name, init string
		supported  bool
	}{
		{"inert", "var _ = strings.TrimSpace", true},
		{"named", "var alias = strings.TrimSpace", false},
		{"executed", `var _ = strings.TrimSpace("")`, false},
		{"local_package", "var _ = local.TrimSpace", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, file := range base.Manifest.Files {
				body := file.Data
				if file.Path == "marker.go" {
					body = []byte(strings.Replace(string(body), "var _ = strings.TrimSpace", test.init, 1))
				}
				if err := os.WriteFile(filepath.Join(dir, file.Path), body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			s = currentSnapshot207(t, s)
			checks := checkReplayRequirements(s)
			if len(checks) != 1 {
				t.Fatal("fixture scope changed")
			}
			c := checks[0]
			if !test.supported {
				if c.ReceiverR02 != nil {
					t.Fatal("unknown package initializer accepted")
				}
				return
			}
			if c.ReceiverR02 == nil || c.SourceStatus != "GUARD_AND_MARKER_PRESENT" ||
				c.ReceiverR02.Marker.Kind != "literal" || c.ReceiverR02.Marker.Literal != "accepted" ||
				c.ConditionsR03 == nil || c.ConditionsR03.ClaimKind != "source_pattern" {
				t.Fatal("nonempty marker source proof missing")
			}
			d := response.BusinessDecisions[0]
			d.ID, d.Disposition, d.EvidenceIDs = c.ID, "source_consistent", []string{c.ID}
			d.Basis = "源码中的 marker 由 helper 返回非空常量。先读取标记并检查错误，旧标记非空时在写入前返回。"
			d.Suggestion = "维持现有输入、读写错误处理和非空标记。"
			qualified := receiverFixtureConditionsR03(c, d)
			if got, err := applyBusinessReview(s, checks, []BusinessDecision{qualified}, sdkReference(s)); err != nil ||
				got[0].Status != "SOURCE_CONSISTENT_REVIEW_REQUIRED" {
				t.Fatalf("source-pattern response rejected: %v %v", err, got[0].Checks)
			}
			qualified.Preconditions = response.BusinessDecisions[0].Preconditions
			got, err := applyBusinessReview(s, checks, []BusinessDecision{qualified}, sdkReference(s))
			if err == nil || got[0].Status != "UNRESOLVED" ||
				!strings.Contains(strings.Join(got[0].Checks, ","), "RECEIVER_PRECONDITION_CONTRACT_NOT_ACKNOWLEDGED") {
				t.Fatalf("archived business wording accepted: %v %v", err, got[0].Checks)
			}
		})
	}
}

func TestResidualArchivedReports(t *testing.T) {
	root := os.Getenv("AUDIT_RESIDUAL_CORPUS")
	live := os.Getenv("AUDIT_RESIDUAL_LIVE")
	if root == "" || live == "" {
		t.Skip("requires frozen development sources and replies")
	}
	for _, item := range []struct {
		id, category, basis, reason, preconditions, suggestion string
		checks                                                 []string
	}{
		{id: "7a4772b09a0c", category: "CM-G04",
			basis:         "GetState 的错误被忽略。若后续 PutState 返回 nil，源码才返回 Success。",
			reason:        "读取返回非 nil 错误时，调用方仍尝试使用读取返回值执行写入。若后续 PutState 成功，源码才返回 Success。",
			preconditions: "GetState 返回非 nil 错误并被丢弃；只有 PutState 成功才到达源码 Success。未验证账本提交。",
			checks:        []string{"SOURCE_GETSTATE_ABSENCE_ERROR_UNPROVED"}},
		{id: "7b235020b417", category: "CM-G05",
			basis:         "原值检查发生在 uint16 窄化后。数值能沿已绑定路径到达 PutState 调用。",
			reason:        "先解析再窄化，守卫检查窄化后的值。通过守卫时转换值可以到达状态写入请求。",
			preconditions: "ParseUint 解析成功，原值超出声明区间且 uint16 窄化结果通过守卫。仅确认到达写入请求。",
			suggestion:    "在窄化前检查原值，保留解析错误处理和有效输入的规范化输出。该写入的错误目前被丢弃，应在联合修复中检查 PutState 的返回错误。",
			checks:        []string{"SOURCE_NUMERIC_ROUTE_COMMIT_UNPROVED", "ADVICE_NUMERIC_ROUTE_WRITE_CHECK_ABSENT"}},
	} {
		discovery, review := premiseArchivedCalls(t, filepath.Join(live, "06-candidate", "attempt", "results.json"), item.id)
		for _, mode := range []string{"recorded", "corrected"} {
			t.Run(item.id+"/"+mode, func(t *testing.T) {
				calls := 0
				caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, target interface{}) (Usage, error) {
					calls++
					switch out := target.(type) {
					case *ModelOutput:
						if err := json.Unmarshal([]byte(discovery), out); err != nil {
							t.Fatal(err)
						}
					case *ReviewOutput:
						if err := json.Unmarshal([]byte(review), out); err != nil {
							t.Fatal(err)
						}
						if calls == 3 {
							fix := out.Decisions[len(out.Decisions)-1]
							if mode == "corrected" {
								fix.Disposition, fix.Basis = "revise", item.basis
								fix.Patch = &ReviewPatch{Reason: &item.reason, Preconditions: &item.preconditions}
								if item.suggestion != "" {
									fix.Patch.Suggestion = &item.suggestion
								}
							}
							out.Decisions = []ReviewDecision{fix}
						}
					default:
						t.Fatalf("unexpected model stage %T", target)
					}
					return Usage{Requests: 1, CostKnownUSD: true}, nil
				}
				report, err := runUnified(context.Background(), Store{Root: t.TempDir()},
					Request{Project: "archived-report-quality", Path: filepath.Join(root, item.id), Mode: "audit", Model: qualityTestConfig()}, caller)
				if err != nil || report.Quality == nil {
					t.Fatalf("audit execution failed: %v", err)
				}
				for _, c := range report.Quality.Candidates {
					if c.Draft.Category != item.category {
						continue
					}
					if mode == "recorded" {
						for _, check := range item.checks {
							if !strings.Contains(strings.Join(c.Checks, ","), check) || c.Disposition != "unresolved" {
								t.Fatalf("recorded residual accepted: %s %v", c.Disposition, c.Checks)
							}
						}
					} else {
						published := false
						for _, f := range report.Findings {
							if f.Category == item.category && f.Reason == item.reason && f.Preconditions == item.preconditions {
								published = true
							}
						}
						if c.Disposition != "revise" || !published || c.Original.Reason == item.reason ||
							report.Quality.Execution != "COMPLETE" {
							t.Fatalf("corrected text rejected: %s %s published=%v %v", report.Quality.Execution, c.Disposition, published, c.Checks)
						}
					}
					if calls != 3 || report.Quality.SourceExecuted {
						t.Fatalf("expected one correction and no subject execution: %d", calls)
					}
					return
				}
				t.Fatal("candidate missing")
			})
		}
	}
}

func TestResidualCheckedWriteAdviceRemainsValid(t *testing.T) {
	root := os.Getenv("AUDIT_RESIDUAL_CORPUS")
	if root == "" {
		t.Skip("requires frozen development sources")
	}
	s, err := SnapshotDir(filepath.Join(root, "25948f36de78"))
	if err != nil {
		t.Fatal(err)
	}
	s = currentSnapshot207(t, s)
	findings := unsignedRouteFindings(s)
	if len(findings) != 1 {
		t.Fatal("checked-route control did not bind")
	}
	f := findings[0]
	f.Suggestion = "先校验原值，保留现有 PutState 错误检查。"
	if got := semanticGuardWitnesses218(s, f, ""); len(got) != 0 {
		t.Fatalf("valid checked-write advice rejected: %v", got)
	}
}
