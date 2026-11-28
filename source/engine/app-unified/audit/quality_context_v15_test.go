package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTransferContextPreservesCompleteSourceWithinBudget(t *testing.T) {
	root := filepath.Join("..", "..")
	items := []struct {
		ID   string `json:"case_id"`
		Path string `json:"path"`
	}{}
	for _, name := range []string{"outputs/quality-v1.5.0/transfer-public.json", "outputs/quality-v1.5.0/business-public.json", "outputs/diverse-audit-v1.3.1/external-public.json"} {
		b, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if e != nil {
			t.Fatal(e)
		}
		var group []struct {
			ID   string `json:"case_id"`
			Path string `json:"path"`
		}
		if e = json.Unmarshal(b, &group); e != nil {
			t.Fatal(e)
		}
		items = append(items, group...)
	}
	records := []map[string]interface{}{}
	maximum := 0
	for _, item := range items {
		caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
			b, e := json.Marshal(in)
			if e != nil {
				t.Fatal(e)
			}
			size := len(b) + len(p)
			if size > 48000 {
				t.Fatalf("%s input %d exceeds complete-source budget", item.ID, size)
			}
			if size > maximum {
				maximum = size
			}
			stage := "candidate_review"
			if p == discoveryContract {
				stage = "discovery"
			}
			records = append(records, map[string]interface{}{"case_id": item.ID, "stage": stage, "complete_input_bytes": size})
			data := in.(map[string]interface{})
			if p == discoveryContract {
				result := out.(*ModelOutput)
				result.Findings = []ModelFinding{}
				facts := data["source_facts"].(*SourceFacts)
				if len(facts.Transfers) > 0 {
					result.Findings = append(result.Findings, ModelFinding{Category: "CM-G05", Evidence: facts.Transfers[0].Evidence, Reason: "context measurement only", Preconditions: "no source execution", Suggestion: "manual review"})
				}
			} else {
				result := out.(*ReviewOutput)
				result.Decisions = []ReviewDecision{}
				for _, c := range data["candidates"].([]map[string]interface{}) {
					result.Decisions = append(result.Decisions, ReviewDecision{ID: c["candidate_id"].(string), Disposition: "unresolved", Basis: "context measurement only"})
				}
			}
			return Usage{Requests: 1}, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "context-" + item.ID, Path: filepath.Join(root, filepath.FromSlash(item.Path)), Mode: "audit", Model: qualityTestConfig()}, caller)
		if e != nil || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
			t.Fatalf("context measurement became execution/approval: %v", e)
		}
	}
	if path := os.Getenv("AUDIT_CONTEXT_REPORT"); path != "" {
		b, _ := json.MarshalIndent(map[string]interface{}{"cases": len(items), "max_input_bytes": maximum, "calls": records, "network_requests": 0, "source_executed": false}, "", "  ")
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(b); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
