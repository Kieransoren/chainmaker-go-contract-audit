package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func correctionUsageR06(known bool) Usage {
	return Usage{Provider: "scripted", Model: "offline-no-provider", Requests: 1, InputTokens: 1, OutputTokens: 1, CostKnownUSD: known, PriceSource: "OFFLINE_SCRIPTED_ZERO_COST_NOT_PROVIDER_METERING"}
}
func TestDeliveryR06BoundedCorrectionLoop(t *testing.T) {
	results := []map[string]interface{}{}
	for _, id := range []string{"002cc397e008", "13c2acb3094b", "f2e2d550cf54", "f9ab649097cc"} {
		t.Run(id, func(t *testing.T) {
			row := replayRowR04(t, id)
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("bounded correction requested more than once")
				}
				if calls == 1 {
					return correctionUsageR06(true), json.Unmarshal(JSON(row.Discovery), out)
				}
				if calls == 2 {
					return correctionUsageR06(true), json.Unmarshal(JSON(row.Review), out)
				}
				data := in.(map[string]interface{})
				raw, _ := data["candidates"].([]map[string]interface{})
				if len(raw) != 1 {
					t.Fatal("one correction candidate required", string(JSON(data)))
				}
				plan := raw[0]["repair_field_plan"]
				wire := string(JSON(plan))
				if !strings.Contains(wire, "field_failures") || !strings.Contains(wire, "host_") {
					t.Fatal("source-bound field feedback missing")
				}
				if (id == "002cc397e008" || id == "13c2acb3094b") && !strings.Contains(wire, "host_helper_context_r06") {
					t.Fatal("helper context not forwarded to actual correction call")
				}
				v := ReviewOutput{Decisions: []ReviewDecision{correctedDecisionR06(id, row.Review.Decisions[0])}}
				return correctionUsageR06(true), json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: id, Mode: "audit", Model: qualityTestConfig()}, caller)
			if e != nil || calls != 3 || r.Quality.Execution != "COMPLETE" || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 || r.Quality.ReviewRepair.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("bad->feedback->correction failed", e, string(JSON(r)))
			}
			results = append(results, map[string]interface{}{"case_id": id, "report": r, "scripted_callbacks": calls, "real_provider_requests": 0, "scope": "Scripted initial rejection and one actual correction-stage callback; not model inference or actual token/cost measurement"})
			if id == "13c2acb3094b" {
				var trace map[string]interface{}
				json.Unmarshal(JSON(r.Quality.ReviewRepair), &trace)
				comp, _ := trace["source_helper_compaction_r06"].(map[string]interface{})
				if comp == nil || comp["original_input_canonical_sha256"] != comp["expanded_input_canonical_sha256"] || comp["after_message_bytes"].(float64) >= comp["before_message_bytes"].(float64) || comp["after_message_bytes"].(float64) > 48000 {
					t.Fatal("context pooling did not preserve and bound the real correction input")
				}
			}
		})
	}
	if p := os.Getenv("AUDIT_DELIVERY_R06_REPAIR_FLOW"); p != "" {
		if e := os.WriteFile(p, JSON(results), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestDeliveryR06CorrectionLimitAndUnknownUsage(t *testing.T) {
	for _, known := range []bool{false, true} {
		name := "unknown-usage"
		if known {
			name = "known-repeated-bad"
		}
		t.Run(name, func(t *testing.T) {
			row := replayRowR04(t, "002cc397e008")
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("unbounded corrective request")
				}
				v := interface{}(row.Review)
				if calls == 1 {
					v = row.Discovery
				}
				return correctionUsageR06(known), json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: name, Mode: "audit", Model: qualityTestConfig()}, caller)
			want := 2
			if known {
				want = 3
			}
			if e != nil || calls != want || r.Quality.Execution != "PARTIAL" || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("unknown usage or repeated failure accepted/retried", e, calls, string(JSON(r)))
			}
		})
	}
}
