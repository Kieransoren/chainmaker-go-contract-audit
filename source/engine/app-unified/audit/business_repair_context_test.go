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

// Replay the exact replies which caused a real pre-send refusal. The transport
// stays in memory; the third reply is a source-bound synthetic correction.
func TestBusinessRepairContextSealedOverflow(t *testing.T) {
	tapes, sources := os.Getenv("AUDIT_DISCOVERY_LIVE_TAPES"), os.Getenv("AUDIT_NESTED_CONTEXT_ROOT")
	if tapes == "" || sources == "" {
		t.Skip("sealed input required")
	}
	raw, err := os.ReadFile(filepath.Join(tapes, "block-02/checkpoint/attempt/results.json"))
	var recorded struct {
		Tasks []struct {
			ID     string `json:"case_id"`
			Report Report `json:"report"`
		} `json:"tasks"`
	}
	if err != nil || json.Unmarshal(raw, &recorded) != nil {
		t.Fatal("sealed replies", err)
	}
	var replies []QualityCall
	for _, row := range recorded.Tasks {
		if row.ID == "e89a92542625" {
			replies = row.Report.Quality.Calls
		}
	}
	if len(replies) != 3 || replies[2].Error != "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT" || replies[2].Usage.Requests != 0 {
		t.Fatal("wrong failure fixture")
	}
	config, err := DeepSeekConfig("offline-business-context")
	if err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport
	defer func() { http.DefaultTransport = transport }()
	requests := 0
	var messages [][]string
	http.DefaultTransport = roundTrip209(func(r *http.Request) (*http.Response, error) {
		requests++
		wire, e := io.ReadAll(r.Body)
		if e != nil {
			return nil, e
		}
		var envelope struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(wire, &envelope) != nil || len(envelope.Messages) != 2 {
			return nil, fmt.Errorf("invalid envelope")
		}
		if len(envelope.Messages[0].Content)+len(envelope.Messages[1].Content) > 48000 {
			t.Fatal("oversized network packet")
		}
		body := ""
		if requests <= 2 {
			body = replies[requests-1].RawOutput
		} else {
			if requests != 3 {
				t.Fatal("unexpected retry")
			}
			var input map[string]interface{}
			decoder := json.NewDecoder(bytes.NewBufferString(envelope.Messages[1].Content))
			decoder.UseNumber()
			if decoder.Decode(&input) != nil {
				t.Fatal("invalid input")
			}
			pool, ok := input["source_repair_evidence_pool242"].(map[string]interface{})
			if !ok {
				t.Fatal("missing evidence pool")
			}
			delete(input, "source_repair_evidence_pool242")
			expanded, ok := expandRepairEvidence242(input, pool)
			if !ok {
				t.Fatal("invalid evidence reference")
			}
			var plan BusinessFieldRepairPlan229
			if json.Unmarshal(JSON(expanded.(map[string]interface{})["business_field_repair_plan229"]), &plan) != nil || len(plan.Items) != 1 {
				t.Fatal("plan incomplete")
			}
			item := plan.Items[0]
			if len(item.Targets) != 2 {
				t.Fatal("unexpected correction fields")
			}
			replacements := map[string]string{
				"basis":         "读取键取自 payload，标记写入键取自 receipt，两者未绑定。后续同一 receipt 更换 payload 时，只有假设 GetState 返回空串且错误为 nil 才通过重复检查，随后两次 PutState 均返回 nil 才到达源码成功响应。空 receipt 仍被拒绝。未验证真实链上提交、回滚或并发。",
				"preconditions": "假设 SDK GetState/PutState 均返回 nil 错误且使用一致的标记视图；首次调用 receipt=rid-a、payload=payload-a 成功写入 consumed/rid-a=\"used\"；随后以相同 receipt=rid-a、不同 payload=payload-b 调用，此时 GetState(\"consumed\",\"payload-b\") 返回空串，old==\"\" 通过重复检查，persist 与 stamp 均成功。未验证真实 SDK、并发、链上提交/回滚与部署可达性。",
			}
			correction := BusinessFieldCorrection229{CheckID: item.CheckID, OriginalDecisionDigest: item.OriginalDecisionDigest,
				Disposition: item.SourceSupportedDisposition, EvidenceIDs: item.CopyExactIdentifiers.EvidenceIDs, CauseIDs: item.CopyExactIdentifiers.CauseIDs, RepairActions: item.CopyExactIdentifiers.RepairActions,
			}
			for _, target := range item.Targets {
				text, exists := replacements[target.Field]
				if !exists {
					t.Fatal("unexpected target", target.Field)
				}
				correction.Edits = append(correction.Edits, BusinessFieldEdit229{Field: target.Field, OriginalTextDigest: target.OriginalTextDigest, Replacement: text})
			}
			// Foreign plans and unresolved references must not enable compaction.
			snap, e := SnapshotDir(filepath.Join(sources, "sources/e89a92542625"))
			if e != nil {
				t.Fatal(e)
			}
			snap.sourceRepairs242 = true
			plain := expanded.(map[string]interface{})
			foreign := plan
			foreign.SourceDigest = "foreign-source"
			plain["business_field_repair_plan229"] = &foreign
			before := string(JSON(plain))
			_, unchanged, witness := prepareReviewContext(snap, envelope.Messages[0].Content, plain)
			if witness != nil || string(JSON(unchanged)) != before {
				t.Fatal("foreign plan compacted")
			}
			plain["business_field_repair_plan229"] = &plan
			plain["unresolved_reference"] = map[string]string{"evidence_ref242": "missing"}
			before = string(JSON(plain))
			_, unchanged, witness = prepareReviewContext(snap, envelope.Messages[0].Content, plain)
			if witness != nil || string(JSON(unchanged)) != before {
				t.Fatal("unresolved reference changed input")
			}
			body = string(JSON(BusinessFieldRepairOutput229{SourceDigest: plan.SourceDigest, PlanDigest: Hash(JSON(&plan)), Corrections: []BusinessFieldCorrection229{correction}}))
		}
		payload := JSON(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"finish_reason": "stop", "message": map[string]string{"content": body}}}, "usage": map[string]int{"prompt_tokens": 2, "completion_tokens": 3}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Request: r}, nil
	})
	caller := func(ctx context.Context, c ModelConfig, prompt string, input, output interface{}) (Usage, error) {
		wire, e := json.Marshal(input)
		if e != nil {
			t.Fatal(e)
		}
		messages = append(messages, []string{prompt, string(wire)})
		return callQualityJSON(ctx, c, prompt, input, output)
	}
	report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: filepath.Join(sources, "sources/e89a92542625"), Mode: "audit", Project: "sealed business repair context", Model: config, DisableDiscoveryEvidencePoolForEvaluation: true}, caller)
	if err != nil || report.Quality == nil || len(messages) != 3 || len(report.Quality.Calls) != 3 || report.Quality.SourceExecuted || report.Quality.Semantics != "UNREVIEWED" {
		t.Fatal("workflow", err, len(messages))
	}
	call := report.Quality.Calls[2]
	baseline := os.Getenv("AUDIT_BUSINESS_CONTEXT_BASELINE") == "1"
	if baseline {
		if requests != 2 || call.Error != "MODEL_CONTEXT_LIMIT_COMPLETE_SOURCE_NOT_SENT" || call.Usage.Requests != 0 || report.Quality.BusinessChecks[0].Status != "UNRESOLVED" {
			t.Fatal("baseline did not reproduce refusal", requests, call.Error)
		}
	} else {
		trace := call.ContextCompaction
		if requests != 3 || call.Error != "" || trace == nil || trace.OriginalSHA != trace.ExpandedSHA || trace.BeforeBytes <= 48000 || trace.AfterBytes > 48000 || report.Quality.BusinessChecks[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
			t.Fatal("repair context/revalidation", requests, call.Error, report.Quality.BusinessChecks[0].Checks, trace)
		}
	}
	if path := os.Getenv("AUDIT_BUSINESS_CONTEXT_CAPTURE"); path != "" {
		data := map[string]interface{}{"messages": messages, "requests": requests, "compaction": call.ContextCompaction, "status": report.Quality.BusinessChecks[0].Status, "error": call.Error, "source_digest": report.SourceDigest, "source_executed": false}
		if os.WriteFile(path, JSON(data), 0600) != nil {
			t.Fatal("capture failed")
		}
	}
	t.Logf("business_context_replay baseline=%v message_bytes=%d requests=%d status=%s", baseline, len(messages[2][0])+len(messages[2][1]), requests, report.Quality.BusinessChecks[0].Status)
}
