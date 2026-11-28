// Normative post-actual217 guard requirements, evaluation-only, zero HTTP.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type gapInput218 struct {
	Block    int               `json:"block"`
	Case     string            `json:"case_id"`
	Issue    string            `json:"manual_issue"`
	Quote    string            `json:"original_field_quote"`
	Record   string            `json:"result_path"`
	SHA      string            `json:"result_sha256"`
	Path     string            `json:"source_path"`
	ReportID string            `json:"report_id"`
	Files    map[string]string `json:"files"`
}
type gapWire218 struct{ attempts int64 }

func (w *gapWire218) RoundTrip(*http.Request) (*http.Response, error) {
	atomic.AddInt64(&w.attempts, 1)
	return nil, fmt.Errorf("NORMATIVE_GAP_NO_HTTP")
}
func TestV218ActualSourceSemanticGaps(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("recorded actual217 fixtures require project root")
	}
	plan := filepath.Join(root, "outputs/quality-v2.1.7-live-pair/semantic-gap-red/20261104-125225-351529/plan.json")
	out := filepath.Join(t.TempDir(), "observations.json")
	raw, e := os.ReadFile(plan)
	var items []gapInput218
	if e != nil || json.Unmarshal(raw, &items) != nil || len(items) != 10 {
		t.Fatal("SIX_NORMATIVE_FOUR_CONTROL_CASES_REQUIRED")
	}
	fence := &gapWire218{}
	previous := http.DefaultTransport
	http.DefaultTransport = fence
	defer func() { http.DefaultTransport = previous }()
	observations := []map[string]interface{}{}
	for _, item := range items {
		t.Run(fmt.Sprintf("%02d-%s-%s", item.Block, item.Case, item.Issue), func(t *testing.T) {
			path := filepath.Join(root, filepath.FromSlash(item.Record))
			raw, e := os.ReadFile(path)
			if e != nil || Hash(raw) != item.SHA {
				t.Fatal("ACTUAL_REPORT_PIN")
			}
			var saved struct {
				Tasks []struct {
					Case   string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if json.Unmarshal(raw, &saved) != nil {
				t.Fatal("ACTUAL_REPORT_JSON")
			}
			var original *Report
			for i := range saved.Tasks {
				if saved.Tasks[i].Case == item.Case && saved.Tasks[i].Report.ID == item.ReportID {
					original = &saved.Tasks[i].Report
				}
			}
			if original == nil || original.Quality == nil || original.Quality.Execution != "COMPLETE" {
				t.Fatal("KNOWN_COMPLETE_ORIGINAL_REQUIRED")
			}
			if item.Issue != "CONTROL" && !strings.Contains(string(JSON(original.Findings)), item.Quote) {
				t.Fatal("EXACT_MANUALLY_REVIEWED_FIELD_QUOTE_REQUIRED")
			}
			source := filepath.Join(root, filepath.FromSlash(item.Path))
			snapshot, e := SnapshotDir(source)
			if e != nil || snapshot.Digest != original.SourceDigest || len(snapshot.Manifest.Files) != len(item.Files) {
				t.Fatal("SOURCE_PIN")
			}
			for _, f := range snapshot.Manifest.Files {
				if item.Files[f.Path] != f.SHA256 {
					t.Fatal("SOURCE_FILE_PIN")
				}
			}
			stages := map[string]QualityCall{}
			for _, c := range original.Quality.Calls {
				if _, ok := stages[c.Stage]; ok {
					t.Fatal("DUPLICATE_STAGE")
				}
				stages[c.Stage] = c
			}
			used := map[string]bool{}
			missing := []string{}
			consumed := 0
			config, e := DeepSeekConfig("normative-gap-no-provider-credential")
			if e != nil {
				t.Fatal(e)
			}
			config.PriceSource = "Exact recorded answers only;0 new requests/tokens/cost, original accounting preserved."
			caller := func(ctx context.Context, c ModelConfig, p string, input, output interface{}) (Usage, error) {
				stage := "candidate_review"
				if _, ok := output.(*ModelOutput); ok {
					stage = "discovery"
				} else if strings.Contains(p, reviewRepairContract) {
					stage = "candidate_review_repair"
				}
				u := Usage{Requests: 0, InputTokens: 0, OutputTokens: 0, CostKnownUSD: true}
				old, ok := stages[stage]
				if !ok || used[stage] {
					missing = append(missing, stage)
					return u, fmt.Errorf("RECORDED_STAGE_UNAVAILABLE_NO_HTTP")
				}
				used[stage] = true
				consumed++
				if callback, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					callback(old.RawOutput)
				}
				if old.Error != "" {
					return u, fmt.Errorf("%s", old.Error)
				}
				if json.Unmarshal([]byte(old.RawOutput), output) != nil {
					return u, fmt.Errorf("RECORDED_JSON")
				}
				return u, nil
			}
			if item.Issue == "SDK_SUCCESS_PRECONDITION_OMITTED" {
				current, ce := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "source-success240-on-historic218", Mode: "audit", Model: config}, caller)
				if ce != nil || current.Quality == nil || current.Quality.Execution != "COMPLETE" || len(current.Findings) != 1 || len(current.Quality.Candidates) != 1 || current.Quality.Candidates[0].SuccessConditions240 == nil || len(missing) != 0 || current.Usage.Requests != 0 {
					t.Fatal("SOURCE_BOUND240_ACTUAL_HISTORICAL_GAP_NOT_CLOSED", ce)
				}
				bound := current.Quality.Candidates[0].SuccessConditions240
				if bound.SourceDigest != current.SourceDigest || current.Findings[0].Preconditions != bound.Text || !strings.Contains(bound.Text, bound.ModelText) || current.Quality.Semantics != "UNREVIEWED" || current.Quality.FixVerification != "NOT_TESTED" || current.Quality.SourceExecuted {
					t.Fatal("SOURCE_BOUND240_HISTORICAL_SCOPE_CHANGED")
				}
				used, missing, consumed = map[string]bool{}, []string{}, 0
			}
			report, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "normative-post-actual217", Mode: "audit", Model: config, LegacySuccessConditionsForEvaluation: true}, caller)
			if err != nil || report.Quality == nil {
				t.Fatal("UNEXPECTED_WORKFLOW_FAILURE", err)
			}
			obs := map[string]interface{}{"block": item.Block, "case_id": item.Case, "issue": item.Issue, "original_report_sha256": item.SHA, "source_digest": snapshot.Digest, "original_execution": original.Quality.Execution, "current_execution": report.Quality.Execution, "actual_provider_requests": 0, "recorded_stages_consumed": consumed, "unavailable_stages": missing, "report": report}
			if item.Issue == "CONTROL" {
				obs["expected_execution"] = "COMPLETE"
				if report.Quality.Execution != "COMPLETE" {
					t.Error("GOOD_RECORDED_CONTROL_REGRESSED")
				}
			} else {
				obs["expected_future_field_guard"] = "UNRESOLVED_OR_BOUNDED_CORRECTION_REQUIRED"
				if report.Quality.Execution == "COMPLETE" {
					t.Error("NORMATIVE_SOURCE_SUPPORTED_CONTENT_GAP_NOT_GUARDED")
				}
				expected := map[string]string{"SOURCE_MEMORY_ROLLBACK_UNPROVEN": "SOURCE_MEMORY_ROLLBACK_UNPROVEN", "HISTORY_SUFFIX_DESCRIBED_AS_PREFIX": "SOURCE_HISTORY_COMPONENT_POSITION_MISMATCH", "SDK_SUCCESS_PRECONDITION_OMITTED": "SOURCE_GUARDED_WRITE_SUCCESS_UNSPECIFIED", "READ_VALUE_NOT_AN_ALTERNATIVE_TO_NIL_ERROR": "SOURCE_READ_VALUE_NOT_NIL_ERROR"}[item.Issue]
				found := false
				for _, c := range report.Quality.Candidates {
					for _, w := range c.SemanticGuards218 {
						found = found || w.Check == expected && w.SourceDigest == report.SourceDigest
					}
				}
				if !found || report.Quality.ReviewRepair == nil || report.Quality.ReviewRepair.CallsAdded != 1 || len(missing) != 1 || missing[0] != "candidate_review_repair" {
					t.Error("EXPECTED_SOURCE_BOUND_SINGLE_CORRECTION_NOT_REQUESTED", expected)
				}
				field := "preconditions"
				if item.Issue == "SOURCE_MEMORY_ROLLBACK_UNPROVEN" {
					field = "reason"
				}
				required := false
				if trace := report.Quality.ReviewRepair; trace != nil {
					for _, plan := range trace.FieldPlans {
						for _, v := range plan.RequiredPatchFields {
							required = required || v == field
						}
					}
				}
				if !required {
					t.Error("ACTUAL_INVALID_ORIGINAL_FIELD_NOT_REQUIRED", field)
				}
				used = map[string]bool{}
				missing = []string{}
				consumed = 0
				legacy, le := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "original217-guard-control", Mode: "audit", Model: config, LegacySuccessConditionsForEvaluation: true, LegacySemanticGuardsForEvaluation: true}, caller)
				if le != nil || legacy.Quality == nil || legacy.Quality.Execution != "COMPLETE" || len(missing) != 0 {
					t.Fatal("ORIGINAL217_PRIVATE_POLICY_CONTROL_CHANGED", le)
				}
				obs["legacy217_execution"] = legacy.Quality.Execution
				// A separate scripted correction tests recovery, not a new model reply.
				// Supply all original final fields explicitly: repairs never silently
				// merge a previous untrusted patch into the original draft.
				if len(original.Findings) != 1 {
					t.Fatal("SINGLE_ORIGINAL_DELIVERY_REQUIRED")
				}
				fixed := original.Findings[0]
				switch item.Issue {
				case "SOURCE_MEMORY_ROLLBACK_UNPROVEN":
					fixed.Reason = strings.ReplaceAll(fixed.Reason, "不受交易回滚约束", "没有部署回滚实验结论")
				case "HISTORY_SUFFIX_DESCRIBED_AS_PREFIX":
					fixed.Preconditions = strings.ReplaceAll(fixed.Preconditions, "历史前缀", "历史后缀")
				case "SDK_SUCCESS_PRECONDITION_OMITTED":
					fixed.Preconditions += "；源码中的 PutState 返回 nil 错误。"
				case "READ_VALUE_NOT_AN_ALTERNATIVE_TO_NIL_ERROR":
					fixed.Preconditions = strings.ReplaceAll(fixed.Preconditions, "（或返回旧值）", "")
				}
				used, missing, consumed = map[string]bool{}, []string{}, 0
				corrections := 0
				controlled := func(ctx context.Context, c ModelConfig, p string, input, output interface{}) (Usage, error) {
					if !strings.Contains(p, reviewRepairContract) {
						return caller(ctx, c, p, input, output)
					}
					corrections++
					if !strings.Contains(string(JSON(input)), "host_source_semantic_obligations") || !strings.Contains(string(JSON(input)), expected) {
						t.Fatal("TYPED_SOURCE_OBLIGATION_MISSING_FROM_CORRECTION")
					}
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, ReviewDecision{ID: v["candidate_id"].(string), Disposition: "revise", Basis: "仅核对源码表达式与错误分支，部署效果和补丁验证仍待执行。", Patch: &ReviewPatch{Reason: &fixed.Reason, Preconditions: &fixed.Preconditions, Suggestion: &fixed.Suggestion}})
					}
					return Usage{Requests: 0, CostKnownUSD: true}, nil
				}
				corrected, ce := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "scripted-semantic-correction218", Mode: "audit", Model: config, LegacySuccessConditionsForEvaluation: true}, controlled)
				if ce != nil || corrected.Quality == nil || corrected.Quality.Execution != "COMPLETE" || corrections != 1 || len(missing) != 0 || len(corrected.Findings) != 1 || corrected.Findings[0].Reason != fixed.Reason || corrected.Findings[0].Preconditions != fixed.Preconditions || corrected.Quality.Semantics != "UNREVIEWED" || corrected.Quality.FixVerification != "NOT_TESTED" || corrected.Quality.SourceExecuted || corrected.Usage.Requests != 0 {
					t.Fatal("SOURCE_FIELD_CORRECTION_NOT_RECOVERED_WITHIN_BOUND", ce, corrections, string(JSON(corrected.Quality)))
				}
				obs["scripted_correction"] = corrected
				obs["scripted_correction_scope"] = "Hand-supplied corrected fields test unified recovery only; no model-generated correction, content approval, code execution or deployed SDK guarantee."
			}
			if report.Usage.Requests != 0 || report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("SCOPE_OR_ZERO_USAGE_CHANGED")
			}
			observations = append(observations, obs)
		})
	}
	if e := AtomicWrite(out, JSON(map[string]interface{}{"observations": observations, "forbidden_http_attempts": atomic.LoadInt64(&fence.attempts), "actual_provider_requests": 0, "scope": "New normative finite source guards; current mechanical COMPLETE never meant full semantic approval. Every original actual report/score unchanged."})); e != nil {
		t.Fatal(e)
	}
	if atomic.LoadInt64(&fence.attempts) != 0 {
		t.Error("HTTP_FENCE_ATTEMPT")
	}
}
