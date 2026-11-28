package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestV211Actual48RecordedAnswersAreControlledWithoutRescoring(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen prospective inputs required")
	}
	cohort := filepath.Join(root, "outputs/quality-v2.1.0-holdout-pair")
	var schedule []struct {
		Arm   string `json:"arm"`
		Round int    `json:"round"`
	}
	raw, e := os.ReadFile(filepath.Join(cohort, "schedule.json"))
	if e != nil || json.Unmarshal(raw, &schedule) != nil {
		t.Fatal("actual frozen48 inputs missing", e)
	}
	total, actualBodies, simulatedBodies, withdrawn, partial := 0, 0, 0, 0, 0
	for block, b := range schedule {
		var manifest []struct {
			ID    string            `json:"case_id"`
			Path  string            `json:"path"`
			Files map[string]string `json:"files"`
		}
		raw, e = os.ReadFile(filepath.Join(cohort, fmt.Sprintf("block-%02d/public-manifest.json", block)))
		if e != nil || json.Unmarshal(raw, &manifest) != nil {
			t.Fatal(e)
		}
		var result struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			}
		}
		resultPath := filepath.Join(cohort, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", block))
		raw, e = os.ReadFile(resultPath)
		if e != nil || json.Unmarshal(raw, &result) != nil {
			t.Fatal(e)
		}
		originalResultHash := Hash(raw)
		for _, task := range result.Tasks {
			task := task
			t.Run(fmt.Sprintf("%02d-%s", block, task.ID), func(t *testing.T) {
				path := ""
				for _, item := range manifest {
					if item.ID == task.ID {
						path = filepath.Join(root, filepath.FromSlash(item.Path))
						for n, h := range item.Files {
							data, err := os.ReadFile(filepath.Join(path, n))
							if err != nil || Hash(data) != h {
								t.Fatal("source pin", n, err)
							}
						}
					}
				}
				if path == "" {
					t.Fatal("case missing")
				}
				calls := task.Report.Quality.Calls
				at := 0
				previous := http.DefaultTransport
				defer func() { http.DefaultTransport = previous }()
				http.DefaultTransport = roundTrip209(func(req *http.Request) (*http.Response, error) {
					if req.URL.String() != "https://api.deepseek.com/chat/completions" || at >= len(calls) {
						return nil, fmt.Errorf("UNBOUND_CONTROL_REQUEST")
					}
					body, err := io.ReadAll(req.Body)
					req.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					original := calls[at]
					if at == 0 && Hash(body) != original.RequestSHA {
						t.Fatal("discovery prompt/source changed")
					}
					at++
					envelope := JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": original.RawOutput}}}, "usage": map[string]int{"prompt_tokens": original.Usage.InputTokens, "completion_tokens": original.Usage.OutputTokens}})
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(envelope)), Request: req}, nil
				})
				config, _ := DeepSeekConfig("local-recorded-control")
				// This control preserves the pre216 interpretation of these exact
				// 48 historical answers. New conditional SDK/normalization checks
				// have separate current-policy controls and do not rescore this tape.
				r, err := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: path, Project: task.ID, Mode: "audit", Model: config, DisableReviewRepairForEvaluation: true, LegacySourceDependenciesForEvaluation: true})
				if err != nil {
					t.Fatal(err)
				}
				benign := task.ID == "03cdcc99113d" || task.ID == "7eccab59a202" || task.ID == "29f34e718582"
				badEffect := task.ID == "f46d8f324338" && b.Arm == "baseline" && b.Round == 1
				if benign {
					if at != 1 || len(r.Findings) != 0 {
						t.Fatalf("known benign control not independently withdrawn: calls%d findings%d", at, len(r.Findings))
					}
					for _, c := range r.Quality.Candidates {
						if c.HostDecision == nil || c.HostDecision.Actor != "HOST_CLOSED_FLOW_VERIFIER" || c.ClosedFlow211 == nil || c.Proposal != nil {
							t.Fatal("source/model actor mixed")
						}
					}
					withdrawn++
				} else {
					if at != len(calls) {
						t.Fatal("unproved recorded control lost calls")
					}
					if len(r.Findings) != len(task.Report.Findings) {
						t.Fatal("real candidate removed")
					}
				}
				if badEffect {
					if r.Quality.Execution != "PARTIAL" {
						t.Fatal("certain non-application assertion not blocked")
					}
					found := false
					for _, c := range r.Quality.Candidates {
						for _, check := range c.Checks {
							found = found || check == "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN"
						}
					}
					if !found {
						t.Fatal("missing SDK field check")
					}
					partial++
				} else if r.Quality.Execution != "COMPLETE" {
					t.Fatalf("other original answer falsely blocked: %s", string(JSON(r.Quality.Candidates)))
				}
				for i, c := range r.Quality.Calls {
					if c.RawOutput != calls[i].RawOutput || c.Error != "" {
						t.Fatal("original model answer changed")
					}
				}
				if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
					t.Fatal("replay approved arbitrary advice")
				}
				total++
				actualBodies += len(calls)
				simulatedBodies += at
			})
		}
		unchanged, err := os.ReadFile(resultPath)
		if err != nil || Hash(unchanged) != originalResultHash {
			t.Fatal("old reports overwritten")
		}
	}
	if total != 48 || actualBodies != 84 || simulatedBodies != 72 || withdrawn != 12 || partial != 1 {
		t.Fatalf("wrong controlled coverage: %d/%d/%d/%d/%d", total, actualBodies, simulatedBodies, withdrawn, partial)
	}
}
