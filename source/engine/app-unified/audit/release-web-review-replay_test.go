package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseWebReviewReplay(t *testing.T) {
	results, source := os.Getenv("AUDIT_RELEASE_REVIEW_REPORTS"), os.Getenv("AUDIT_RELEASE_REVIEW_CASE")
	if results == "" || source == "" {
		t.Skip("requires the frozen formal CLI/Web reports and source")
	}
	for _, entry := range []string{"web", "cli"} {
		data, err := os.ReadFile(filepath.Join(results, entry+"-7a4772b09a0c", "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		var historical Report
		if err := json.Unmarshal(data, &historical); err != nil || historical.Quality == nil {
			t.Fatal("archived production report invalid")
		}
		indexed := historical.Quality.Calls
		if len(indexed) < 2 || indexed[0].Stage != "discovery" || indexed[1].Stage != "candidate_review" {
			t.Fatal("production response stages changed")
		}
		modes := []string{"recorded"}
		if entry == "web" {
			modes = append(modes, "reendorsed", "different_operation", "unrelated_sentence")
			if len(indexed) != 3 || indexed[2].Stage != "candidate_review_repair" {
				t.Fatal("production Web repair missing")
			}
		}
		for _, mode := range modes {
			t.Run(entry+"/"+mode, func(t *testing.T) {
				n := 0
				caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
					if n >= len(indexed) {
						t.Fatal("new model call required")
					}
					if err := json.Unmarshal([]byte(indexed[n].RawOutput), out); err != nil {
						t.Fatal(err)
					}
					n++
					if review, ok := out.(*ReviewOutput); ok && mode != "recorded" {
						d := &review.Decisions[0]
						switch mode {
						case "reendorsed":
							d.Basis = "原 reason 声称读取失败后仍会“返回 Success”，这一表述正确；即使 PutState 返回错误也会返回 Success。"
						case "different_operation":
							d.Basis = "原 reason 声称读取失败后仍会“返回 Success”，这一表述不准确：其后可以尝试写入；只有 GetState 返回 nil 时才继续。"
						case "unrelated_sentence":
							d.Basis = "原 reason 声称读取失败后仍会“返回 Success”，这一表述不准确。另一条独立流程需要 PutState 返回 nil。"
						}
					}
					return Usage{Requests: 1, CostKnownUSD: true}, nil
				}
				r, err := runUnified(context.Background(), Store{Root: t.TempDir()},
					Request{Project: "production-web-review-replay", Path: source, Mode: "audit", Model: qualityTestConfig()}, caller)
				if err != nil || r.Quality == nil || r.Quality.SourceExecuted || len(r.Quality.Candidates) != 1 {
					t.Fatalf("archive did not replay: %v", err)
				}
				c := r.Quality.Candidates[0]
				if mode == "recorded" {
					if r.Quality.Execution != "COMPLETE" || c.Disposition != "revise" || n != 2 ||
						len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Reason, "PutState 返回 nil") {
						t.Fatalf("correctly disputed quotation rejected: %s %s %d %v", r.Quality.Execution, c.Disposition, n, c.Checks)
					}
				} else if r.Quality.Execution != "PARTIAL" || c.Disposition != "unresolved" || n != 3 ||
					!strings.Contains(strings.Join(c.Checks, ","), "SOURCE_READ_ERROR_SUCCESS_REQUIRES_LATER_WRITE_NIL") {
					t.Fatalf("unproved assertion accepted: %s %s %d %v", r.Quality.Execution, c.Disposition, n, c.Checks)
				}
			})
		}
	}
}
