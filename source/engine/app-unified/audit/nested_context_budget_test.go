package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// This cohort is now development data. Recorded discovery output only; no
// external inference, source execution, patch execution or success scoring.
func TestNestedContextBudgetRecorded(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if root == "" {
		t.Skip("archived budget study requires AUDIT_NESTED_CONTEXT_ROOT")
	}
	rows := []map[string]interface{}{}
	for _, block := range []int{1, 3, 4, 6} {
		var results struct {
			Tasks []struct {
				CaseID string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		raw, err := os.ReadFile(filepath.Join(root, "model-comparison", fmt.Sprintf("block-%02d", block), "checkpoint/attempt/results.json"))
		if err != nil || json.Unmarshal(raw, &results) != nil {
			t.Fatal("recorded results", err)
		}
		for _, task := range results.Tasks {
			t.Run(fmt.Sprintf("%02d-%s", block, task.CaseID), func(t *testing.T) {
				var discovery string
				for _, call := range task.Report.Quality.Calls {
					if call.Stage == "discovery" {
						discovery = call.RawOutput
					}
				}
				if discovery == "" {
					t.Fatal("missing recorded discovery")
				}
				count := 0
				caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
					count++
					if count == 1 {
						return Usage{CostKnownUSD: true}, json.Unmarshal([]byte(discovery), out)
					}
					if count != 2 {
						t.Fatal("unexpected third callback")
					}
					data := in.(map[string]interface{})
					before, _ := json.Marshal(data)
					if os.Getenv("AUDIT_NESTED_CONTEXT_FIXED") == "1" && len(before)+len(prompt) > 48000 {
						t.Fatal("first review still exceeds cap", len(before)+len(prompt))
					}
					snap, e := SnapshotDir(filepath.Join(root, "sources", task.CaseID))
					if e != nil {
						t.Fatal(e)
					}
					snap.sourceRepairs242 = true
					stats := compactRepairEvidence242(snap, data)
					after, _ := json.Marshal(data)
					extra := 0
					if stats != nil {
						extra = len(sourceEvidenceProtocol242)
					}
					fields := map[string]int{}
					var object map[string]json.RawMessage
					json.Unmarshal(before, &object)
					for k, v := range object {
						fields[k] = len(v)
					}
					rows = append(rows, map[string]interface{}{"block": block, "case_id": task.CaseID, "before": len(before) + len(prompt), "after": len(after) + len(prompt) + extra, "compaction": stats, "field_bytes": fields})
					t.Logf("message_bytes before=%d after=%d", len(before)+len(prompt), len(after)+len(prompt)+extra)
					return Usage{CostKnownUSD: true}, fmt.Errorf("OFFLINE_CAPTURE_COMPLETE_NO_PROVIDER")
				}
				report, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "recorded-context-diagnostic", Path: filepath.Join(root, "sources", task.CaseID), Mode: "audit", Model: qualityTestConfig()}, caller)
				if e != nil || count != 2 || report.Quality.SourceExecuted || report.Gate != "REVIEW_REQUIRED" {
					t.Fatal("diagnostic flow", e, count)
				}
				if os.Getenv("AUDIT_NESTED_CONTEXT_FIXED") == "1" {
					trace := report.Quality.Calls[1].ContextCompaction
					want := task.CaseID == "4f09f3d5f553" || task.CaseID == "e89a92542625"
					if (trace != nil) != want {
						t.Fatal("unexpected pooling", trace)
					}
					if trace != nil && (trace.OriginalSHA != trace.ExpandedSHA || trace.AfterBytes >= trace.BeforeBytes || trace.AfterBytes > 48000) {
						t.Fatal("invalid input witness", trace)
					}
				}
			})
		}
	}
	if p := os.Getenv("AUDIT_NESTED_CONTEXT_OUTPUT"); p != "" {
		if e := os.WriteFile(p, JSON(rows), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
