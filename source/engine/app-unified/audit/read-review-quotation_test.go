package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadReviewQuotationWithRecordedResponse(t *testing.T) {
	path, results := os.Getenv("AUDIT_REVIEW_QUOTE_CASE"), os.Getenv("AUDIT_REVIEW_QUOTE_RESULTS")
	if path == "" || results == "" {
		t.Skip("requires the pinned regression source and recorded replies")
	}
	raw, err := os.ReadFile(results)
	if err != nil {
		t.Fatal(err)
	}
	var archived struct {
		Tasks []struct {
			CaseID string `json:"case_id"`
			Report Report `json:"report"`
		} `json:"tasks"`
	}
	if err = json.Unmarshal(raw, &archived); err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, task := range archived.Tasks {
		if task.CaseID != "7a4772b09a0c" || task.Report.Quality == nil {
			continue
		}
		for i, c := range task.Report.Quality.Calls {
			stages := []string{"discovery", "candidate_review", "candidate_review_repair"}
			if i >= len(stages) || c.Stage != stages[i] {
				t.Fatal("recorded stage ordering changed")
			}
			calls = append(calls, c.RawOutput)
		}
	}
	if len(calls) != 3 {
		t.Fatal("recorded reply set is incomplete")
	}
	for _, mode := range []string{"recorded", "endorsement", "wrong_sdk_call", "unqualified_reason"} {
		t.Run(mode, func(t *testing.T) {
			n := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, target interface{}) (Usage, error) {
				if n >= len(calls) {
					t.Fatal("replay exceeded one correction")
				}
				if err := json.Unmarshal([]byte(calls[n]), target); err != nil {
					t.Fatal(err)
				}
				n++
				if out, ok := target.(*ReviewOutput); ok && mode != "recorded" {
					if len(out.Decisions) != 1 || out.Decisions[0].Patch == nil {
						t.Fatal("recorded decision shape changed")
					}
					d := &out.Decisions[0]
					switch mode {
					case "endorsement":
						d.Basis = "原 reason 声称读取失败后仍会“返回 Success”，这一说法成立。"
					case "wrong_sdk_call":
						d.Basis = "原 reason 声称读取失败后仍会“返回 Success”，这需要 GetState 返回 nil 才能继续。"
					case "unqualified_reason":
						reason := "readStored 读取错误被调用者丢弃，后续执行 PutState 并返回 Success。"
						d.Patch.Reason = &reason
					}
				}
				return Usage{Requests: 1, CostKnownUSD: true}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: filepath.Join(t.TempDir(), "store")},
				Request{Project: "review-quotation-regression", Path: path, Mode: "audit", Model: qualityTestConfig()}, caller)
			if err != nil || r.Quality == nil || r.Quality.SourceExecuted || len(r.Quality.Candidates) != 1 {
				t.Fatalf("recorded audit did not reproduce: %v", err)
			}
			c := r.Quality.Candidates[0]
			if mode == "recorded" {
				if r.Quality.Execution != "COMPLETE" || c.Disposition != "revise" || n != 2 ||
					len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Reason, "PutState 返回 nil") ||
					strings.Contains(c.Original.Reason, "PutState 返回 nil") {
					t.Fatalf("corrected quote not accepted directly: %s %s %d %v", r.Quality.Execution, c.Disposition, n, c.Checks)
				}
			} else if r.Quality.Execution != "PARTIAL" || c.Disposition != "unresolved" || n != 3 ||
				!strings.Contains(strings.Join(c.Checks, ","), "SOURCE_READ_ERROR_SUCCESS_REQUIRES_LATER_WRITE_NIL") {
				t.Fatalf("unsupported assertion was relaxed: %s %s %d %v", r.Quality.Execution, c.Disposition, n, c.Checks)
			}
		})
	}
}
