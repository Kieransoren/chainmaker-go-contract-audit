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

type discoveryReplayArm struct {
	Report   Report
	Messages [][]string
}

func runDiscoveryEvidenceReplay(t *testing.T, source string, replies []QualityCall, disabled bool) discoveryReplayArm {
	t.Helper()
	config, err := DeepSeekConfig("offline-discovery-evidence")
	if err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport
	defer func() { http.DefaultTransport = transport }()
	var arm discoveryReplayArm
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		if len(arm.Messages) >= 2 {
			return nil, fmt.Errorf("offline replay unexpectedly attempted a third request")
		}
		f, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		var envelope struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(f, &envelope) != nil || len(envelope.Messages) != 2 ||
			envelope.Messages[0].Role != "system" || envelope.Messages[1].Role != "user" {
			return nil, fmt.Errorf("unexpected request")
		}
		prompt, input := envelope.Messages[0].Content, envelope.Messages[1].Content
		if len(prompt)+len(input) > 48000 || validateModelInput210([]byte(input)) != nil {
			return nil, fmt.Errorf("production request limits changed")
		}
		raw := replies[len(arm.Messages)].RawOutput
		arm.Messages = append(arm.Messages, []string{prompt, input})
		payload := JSON(map[string]interface{}{
			"choices": []interface{}{map[string]interface{}{"finish_reason": "stop", "message": map[string]string{"content": raw}}},
			"usage":   map[string]int{"prompt_tokens": 2, "completion_tokens": 3},
		})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Request: r}, nil
	})
	arm.Report, err = Run(context.Background(), Store{Root: t.TempDir()},
		Request{Path: source, Project: "discovery pooling ablation", Mode: "audit", Model: config,
			DisableDiscoveryEvidencePoolForEvaluation: disabled,
			DisableReviewRepairForEvaluation:          true, DisableBusinessRepairForEvaluation: true})
	if err != nil || len(arm.Messages) != 2 || arm.Report.Quality == nil || arm.Report.Quality.SourceExecuted ||
		arm.Report.Quality.Semantics != "UNREVIEWED" || len(arm.Report.Quality.Calls) != 2 {
		t.Fatal("offline transport or semantic scope changed", err, arm.Report.Diagnostics)
	}
	return arm
}

func TestDiscoveryEvidencePairedReplay(t *testing.T) {
	tapes := os.Getenv("AUDIT_CURRENT_DISCOVERY_TAPES")
	sources := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("requires the sealed discovery cohort")
	}
	for _, block := range []int{1, 3, 4, 6} {
		path := filepath.Join(tapes, fmt.Sprintf("block-%02d", block), "checkpoint/attempt/results.json")
		data, err := os.ReadFile(path)
		var recorded struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if err != nil || json.Unmarshal(data, &recorded) != nil || len(recorded.Tasks) == 0 {
			t.Fatal("sealed cohort incomplete", err)
		}
		for _, row := range recorded.Tasks {
			t.Run(fmt.Sprintf("%d-%s", block, row.ID), func(t *testing.T) {
				if row.Report.Quality == nil || len(row.Report.Quality.Calls) < 2 {
					t.Fatal("missing recorded reply")
				}
				source := filepath.Join(sources, "sources", row.ID)
				baseline := runDiscoveryEvidenceReplay(t, source, row.Report.Quality.Calls, true)
				candidate := runDiscoveryEvidenceReplay(t, source, row.Report.Quality.Calls, false)
				trace := candidate.Report.Quality.Calls[0].DiscoveryCompaction
				_, canonical, ok := genericHelperInputR06(json.RawMessage(baseline.Messages[0][1]))
				if !ok || baseline.Report.Quality.Calls[0].DiscoveryCompaction != nil || trace == nil ||
					trace.OriginalSHA != Hash(canonical) || trace.ExpandedSHA != trace.OriginalSHA ||
					trace.BeforeBytes != len(baseline.Messages[0][0])+len(baseline.Messages[0][1]) ||
					trace.AfterBytes != len(candidate.Messages[0][0])+len(candidate.Messages[0][1]) || trace.AfterBytes >= trace.BeforeBytes {
					t.Fatal("discovery round-trip or actual wire measurement failed", trace)
				}
				generic, _, ok := genericHelperInputR06(json.RawMessage(candidate.Messages[0][1]))
				if !ok {
					t.Fatal("pooled request is invalid JSON")
				}
				root := generic.(map[string]interface{})
				pool, ok := root["source_repair_evidence_pool242"].(map[string]interface{})
				if !ok {
					t.Fatal("pooled request omitted the reference table")
				}
				delete(root, "source_repair_evidence_pool242")
				expanded, ok := expandRepairEvidence242(root, pool)
				rebuilt, err := json.Marshal(expanded)
				if !ok || err != nil || !bytes.Equal(rebuilt, canonical) {
					t.Fatal("actual request expansion differs from baseline")
				}
				var before, after map[string]json.RawMessage
				if json.Unmarshal([]byte(baseline.Messages[0][1]), &before) != nil ||
					json.Unmarshal([]byte(candidate.Messages[0][1]), &after) != nil {
					t.Fatal("unexpected discovery inputs")
				}
				for name, value := range before {
					if name != "business_checks" && !bytes.Equal(value, after[name]) {
						t.Fatal("discovery changed a protected input section", name)
					}
				}
				a, b := baseline.Report, candidate.Report
				if a.Gate != b.Gate || a.SourceDigest != b.SourceDigest || a.AIStatus != b.AIStatus ||
					!bytes.Equal(JSON(a.Findings), JSON(b.Findings)) || !bytes.Equal(JSON(a.Quality.Candidates), JSON(b.Quality.Candidates)) ||
					!bytes.Equal(JSON(a.Quality.BusinessChecks), JSON(b.Quality.BusinessChecks)) ||
					baseline.Messages[1][0] != candidate.Messages[1][0] || baseline.Messages[1][1] != candidate.Messages[1][1] {
					t.Fatal("fixed-reply classifications, review input or validated text changed")
				}
				t.Logf("discovery_ab %s %d %d %d %d", row.ID, trace.BeforeBytes, trace.AfterBytes, trace.Evidence.References, trace.Evidence.PoolEntries)
			})
		}
	}
}

func BenchmarkDiscoveryEvidenceEncoding(b *testing.B) {
	root := os.Getenv("AUDIT_CURRENT_DISCOVERY_WIRES")
	sources := os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if root == "" || sources == "" {
		b.Skip("requires sealed discovery inputs")
	}
	for _, id := range []string{"e89a92542625", "eba843d677be"} {
		b.Run(id, func(b *testing.B) {
			raw, err := os.ReadFile(filepath.Join(root, id+".json"))
			var envelope struct {
				Messages []struct{ Content string } `json:"messages"`
			}
			if err != nil || json.Unmarshal(raw, &envelope) != nil || len(envelope.Messages) != 2 {
				b.Fatal("sealed discovery request missing", err)
			}
			src, err := SnapshotDir(filepath.Join(sources, "sources", id))
			if err != nil {
				b.Fatal(err)
			}
			src.sourceRepairs242 = true
			var data map[string]interface{}
			decode := json.NewDecoder(bytes.NewBufferString(envelope.Messages[1].Content))
			decode.UseNumber()
			if err := decode.Decode(&data); err != nil {
				b.Fatal(err)
			}
			rawChecks, err := json.Marshal(data["business_checks"])
			var checks []BusinessCheck
			if err != nil || json.Unmarshal(rawChecks, &checks) != nil {
				b.Fatal("recorded business checks failed to decode")
			}
			data["business_checks"] = checks
			prompt := envelope.Messages[0].Content
			for _, compact := range []bool{false, true} {
				label := "baseline"
				if compact {
					label = "pooled"
				}
				b.Run(label, func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						wire := data
						if compact {
							var witness *ReviewContextCompaction
							_, wire, witness = prepareDiscoveryContext(src, prompt, data)
							if witness == nil {
								b.Fatal("sealed input unexpectedly had no pooling")
							}
						}
						if _, err := json.Marshal(wire); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}
