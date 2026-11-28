package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type premiseReplay struct {
	slot, id, check, reason, preconditions, basis string
}

func TestRuntimePremiseHistoricalFindings(t *testing.T) {
	corpus, live := os.Getenv("AUDIT_RUNTIME_PREMISE_CORPUS"), os.Getenv("AUDIT_RUNTIME_PREMISE_LIVE")
	if corpus == "" || live == "" {
		t.Skip("requires the pinned regression sources and saved provider responses")
	}
	cases := []premiseReplay{
		{slot: "03-candidate", id: "a26e9c8c5c2a", check: "SOURCE_CLOCK_DIVERGENCE_NOT_NECESSARY",
			reason:        "空 body 时调用传入的本地时钟。若不同节点的时钟值不同，各节点执行同一交易会得到不同结果。这是源码上的可能差异。",
			preconditions: "body 为空，相关调用正常返回；PutState 成功才到达源码 Success。未验证实际账本提交。",
			basis:         "依据是空输入时的本地时钟回调。若时钟值不同，各节点执行同一交易会得到不同值，源码不能推出实际节点一定分歧。"},
		{slot: "06-candidate", id: "7a4772b09a0c", check: "SOURCE_READ_ERROR_SUCCESS_REQUIRES_LATER_WRITE_NIL",
			reason:        "读取错误被调用方忽略，源码仍会尝试后续写入。只有 PutState 成功，才返回 Success。",
			preconditions: "GetState 返回非 nil 错误并被丢弃；PutState 成功。未验证实际账本提交。",
			basis:         "读取错误不会提前阻止写入。PutState 成功是到达源码 Success 的必要条件。"},
	}
	for _, c := range cases {
		model, review := premiseArchivedCalls(t, filepath.Join(live, c.slot, "attempt", "results.json"), c.id)
		for _, mode := range []string{"recorded", "qualified", "corrected"} {
			t.Run(c.id+"/"+mode, func(t *testing.T) {
				r := premiseAudit(t, filepath.Join(corpus, c.id), mode, c, model, review)
				if len(r.Quality.Candidates) != 1 {
					t.Fatalf("recorded candidate coverage changed: %d", len(r.Quality.Candidates))
				}
				record := r.Quality.Candidates[0]
				if mode == "recorded" {
					if r.Quality.Execution != "PARTIAL" || record.Disposition != "unresolved" ||
						!strings.Contains(strings.Join(record.Checks, ","), c.check) {
						t.Fatalf("recorded semantic error accepted: %s %s %v", r.Quality.Execution, record.Disposition, record.Checks)
					}
					if r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 {
						t.Fatal("missing bounded correction or duplicate correction")
					}
					return
				}
				if r.Quality.Execution != "COMPLETE" || (record.Disposition != "accept" && record.Disposition != "revise") ||
					strings.Contains(strings.Join(record.Checks, ","), c.check) {
					t.Fatalf("qualified finding rejected: %s %s %v", r.Quality.Execution, record.Disposition, record.Checks)
				}
				if mode == "corrected" && (r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 ||
					len(r.Findings) != 1 || r.Findings[0].Reason != c.reason || record.Original.Reason == c.reason) {
					t.Fatal("qualified correction missing, or original was overwritten")
				}
			})
		}
	}
}

func premiseArchivedCalls(t *testing.T, path, id string) (string, string) {
	t.Helper()
	var archived struct {
		Tasks []struct {
			CaseID string `json:"case_id"`
			Report Report `json:"report"`
		} `json:"tasks"`
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &archived) != nil {
		t.Fatalf("cannot read frozen responses: %v", err)
	}
	for _, row := range archived.Tasks {
		if row.CaseID == id && row.Report.Quality != nil {
			calls := row.Report.Quality.Calls
			if len(calls) == 2 && calls[0].Stage == "discovery" && calls[1].Stage == "candidate_review" {
				return calls[0].RawOutput, calls[1].RawOutput
			}
		}
	}
	t.Fatal("historical case responses missing")
	return "", ""
}

func premiseAudit(t *testing.T, path, mode string, c premiseReplay, discovery, review string) Report {
	t.Helper()
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, target interface{}) (Usage, error) {
		calls++
		switch out := target.(type) {
		case *ModelOutput:
			if err := json.Unmarshal([]byte(discovery), out); err != nil || len(out.Findings) != 1 {
				t.Fatal("recorded discovery shape changed")
			}
			if mode == "qualified" {
				out.Findings[0].Reason, out.Findings[0].Preconditions = c.reason, c.preconditions
			}
		case *ReviewOutput:
			if err := json.Unmarshal([]byte(review), out); err != nil || len(out.Decisions) != 1 {
				t.Fatal("recorded review shape changed")
			}
			if mode == "qualified" {
				out.Decisions[0].Basis = c.basis
			}
			if mode == "corrected" && calls == 3 {
				out.Decisions[0].Basis = c.basis
				out.Decisions[0].Disposition = "revise"
				out.Decisions[0].Patch = &ReviewPatch{Reason: &c.reason, Preconditions: &c.preconditions}
			}
		default:
			t.Fatalf("unexpected pipeline response type %T", target)
		}
		if calls > 3 {
			t.Fatal("single correction limit exceeded")
		}
		return Usage{Requests: 1, CostKnownUSD: true}, nil
	}
	r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
		Request{Project: "recorded-premise-regression", Path: path, Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil || r.Quality == nil || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
		t.Fatalf("unexpected pipeline state: %v", err)
	}
	return r
}
