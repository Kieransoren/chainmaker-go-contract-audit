// Normative post-real218 composition requirements, evaluation only, no HTTP.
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

type compInput219 struct {
	Block    int               `json:"block"`
	Case     string            `json:"case_id"`
	Issue    string            `json:"manual_issue"`
	Record   string            `json:"result_path"`
	SHA      string            `json:"result_sha256"`
	Path     string            `json:"source_path"`
	ReportID string            `json:"report_id"`
	Files    map[string]string `json:"files"`
}
type compWire219 struct{ attempts int64 }

func (w *compWire219) RoundTrip(*http.Request) (*http.Response, error) {
	atomic.AddInt64(&w.attempts, 1)
	return nil, fmt.Errorf("NORMATIVE_COMPOSITION_NO_HTTP")
}
func TestV219ActualCompositionGaps(t *testing.T) {
	root, plan, out := os.Getenv("AUDIT_PROJECT_ROOT"), os.Getenv("AUDIT_COMP_PLAN219"), os.Getenv("AUDIT_COMP_OUT219")
	if root == "" {
		t.Skip("actual218 fixtures require project root")
	}
	if plan == "" {
		plan = filepath.Join(root, "outputs/quality-v2.1.8-live-pair/composition-red/20261104-144719-010557/plan.json")
	}
	if out == "" {
		out = filepath.Join(t.TempDir(), "observations.json")
	}
	raw, e := os.ReadFile(plan)
	var items []compInput219
	if e != nil || json.Unmarshal(raw, &items) != nil || len(items) != 5 {
		t.Fatal("THREE_GAPS_TWO_CONTROLS_REQUIRED")
	}
	fence := &compWire219{}
	prior := http.DefaultTransport
	http.DefaultTransport = fence
	defer func() { http.DefaultTransport = prior }()
	observations := []map[string]interface{}{}
	for _, item := range items {
		modes := []bool{false}
		if item.Issue == "ORIGINAL_DRAFT_CORRECTION_FIELDS_NOT_EXPLICIT" {
			modes = append(modes, true)
		}
		for _, scripted := range modes {
			t.Run(fmt.Sprintf("%02d-%s-%s-scripted%v", item.Block, item.Case, item.Issue, scripted), func(t *testing.T) {
				path := filepath.Join(root, filepath.FromSlash(item.Record))
				raw, e := os.ReadFile(path)
				if e != nil || Hash(raw) != item.SHA {
					t.Fatal("ORIGINAL_REPORT_PIN")
				}
				var saved struct {
					Tasks []struct {
						Case   string `json:"case_id"`
						Report Report `json:"report"`
					} `json:"tasks"`
				}
				if json.Unmarshal(raw, &saved) != nil {
					t.Fatal("REPORT_JSON")
				}
				var original *Report
				for i := range saved.Tasks {
					if saved.Tasks[i].Case == item.Case && saved.Tasks[i].Report.ID == item.ReportID {
						original = &saved.Tasks[i].Report
					}
				}
				if original == nil || original.Quality == nil {
					t.Fatal("EXACT_REPORT_REQUIRED")
				}
				source := filepath.Join(root, filepath.FromSlash(item.Path))
				s, e := SnapshotDir(source)
				if e != nil || s.Digest != original.SourceDigest || len(s.Manifest.Files) != len(item.Files) {
					t.Fatal("SOURCE_DIGEST")
				}
				for _, f := range s.Manifest.Files {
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
				consumed, scriptedCalls := 0, 0
				config, e := DeepSeekConfig("recorded-composition-no-provider-credential")
				if e != nil {
					t.Fatal(e)
				}
				config.PriceSource = "Exact stored answers,0 requests/tokens/cost; historical usage unchanged."
				caller := func(ctx context.Context, c ModelConfig, p string, in, out interface{}) (Usage, error) {
					stage := "candidate_review"
					if _, ok := out.(*ModelOutput); ok {
						stage = "discovery"
					} else if strings.Contains(p, reviewRepairContract) {
						stage = "candidate_review_repair"
					}
					u := Usage{Requests: 0, CostKnownUSD: true}
					old, ok := stages[stage]
					if !ok || used[stage] {
						missing = append(missing, stage)
						return u, fmt.Errorf("RECORDED_STAGE_UNAVAILABLE_NO_HTTP")
					}
					used[stage] = true
					consumed++
					if scripted && stage == "candidate_review_repair" {
						var first, fix ReviewOutput
						if json.Unmarshal([]byte(stages["candidate_review"].RawOutput), &first) != nil || json.Unmarshal([]byte(old.RawOutput), &fix) != nil || len(first.Decisions) != 1 || len(fix.Decisions) != 1 || first.Decisions[0].Patch == nil || fix.Decisions[0].Patch == nil {
							t.Fatal("SCRIPTED_FIELD_INPUTS")
						}
						fix.Decisions[0].Patch.Reason = first.Decisions[0].Patch.Reason
						fix.Decisions[0].Patch.Suggestion = first.Decisions[0].Patch.Suggestion
						old.RawOutput = string(JSON(fix))
						scriptedCalls++
						consumed--
					}
					if cb, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
						cb(old.RawOutput)
					}
					if old.Error != "" {
						return u, fmt.Errorf("%s", old.Error)
					}
					if json.Unmarshal([]byte(old.RawOutput), out) != nil {
						return u, fmt.Errorf("RECORDED_JSON")
					}
					return u, nil
				}
				r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "normative-composition219", Mode: "audit", Model: config}, caller)
				if err != nil || r.Quality == nil {
					t.Fatal("WORKFLOW", err)
				}
				obs := map[string]interface{}{"block": item.Block, "case_id": item.Case, "issue": item.Issue, "original_execution": original.Quality.Execution, "current_execution": r.Quality.Execution, "recorded_stages_consumed": consumed, "unavailable_stages": missing, "actual_provider_requests": 0, "scripted_correction_calls": scriptedCalls, "scripted_content_not_a_model_result": scripted, "report": r}
				switch item.Issue {
				case "GLOBAL_DECLARATION_CURRENT_COPY_FALSE_POSITIVE":
					if r.Quality.Execution != "COMPLETE" || len(r.Findings) != 0 {
						t.Error("CLOSED_GLOBAL_CURRENT_INPUT_CANDIDATE_NOT_BOUND")
					}
				case "QUOTED_HISTORY_CRITICISM_FALSE_POSITIVE":
					if r.Quality.Execution != "COMPLETE" || len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Preconditions, "历史后缀") {
						t.Error("CORRECT_QUOTED_CRITICISM_STILL_REJECTED")
					}
				case "ORIGINAL_DRAFT_CORRECTION_FIELDS_NOT_EXPLICIT":
					trace := r.Quality.ReviewRepair
					fields := map[string]bool{}
					if trace != nil {
						for _, p := range trace.FieldPlans {
							for _, f := range p.RequiredPatchFields {
								fields[f] = true
							}
						}
					}
					if trace == nil || !fields["reason"] || !fields["preconditions"] || !fields["suggestion"] {
						t.Fatal("FIELD_PLAN_INCOMPLETE")
					}
					if scripted {
						var first ReviewOutput
						json.Unmarshal([]byte(stages["candidate_review"].RawOutput), &first)
						if trace.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || trace.CallsAdded != 1 || scriptedCalls != 1 || len(r.Findings) != 1 || r.Findings[0].Reason != *first.Decisions[0].Patch.Reason || r.Findings[0].Suggestion != *first.Decisions[0].Patch.Suggestion || r.Quality.Execution != "PARTIAL" || len(r.Quality.RejectedModel) != len(original.Quality.RejectedModel) {
							t.Error("SCRIPTED_COMPLETE_FIELDS_NOT_RECOVERED_OR_BAD_QUOTE_APPROVED", trace.Status)
						}
						if trace.InitialOutput.Decisions[0].Patch == nil || *trace.InitialOutput.Decisions[0].Patch.Preconditions != *first.Decisions[0].Patch.Preconditions {
							t.Error("INITIAL_PROPOSAL_MUTATED")
						}
					} else if !strings.HasPrefix(trace.Error, "REPAIR_REQUIRED_PATCH_FIELD_MISSING:") {
						t.Error("SOURCE_FIELD_RETENTION_NOT_EXPLICIT_OR_PARTIAL_PATCH_PASSED")
					}
					obs["required_patch_fields_seen"] = fields
				default:
					if !strings.HasPrefix(item.Issue, "CONTROL_") || r.Quality.Execution != "COMPLETE" || len(r.Findings) != 1 || r.Findings[0].Category != original.Findings[0].Category {
						t.Error("SUPPORTED_RISK_CONTROL_CHANGED")
					}
				}
				if r.Usage.Requests != 0 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted || len(missing) != 0 {
					t.Error("SCOPE_USAGE_OR_TAPE_CHANGED")
				}
				observations = append(observations, obs)
			})
		}
	}
	if e := AtomicWrite(out, JSON(map[string]interface{}{"observations": observations, "forbidden_http_attempts": atomic.LoadInt64(&fence.attempts), "new_provider_requests": 0, "scope": "New finite composition requirements only. Original scores/raw/final reports unchanged. Exact stored replies are never fabricated; one explicitly marked synthetic complete-field correction tests recovery separately and is not a model-quality observation."})); e != nil {
		t.Fatal(e)
	}
	if atomic.LoadInt64(&fence.attempts) != 0 {
		t.Error("HTTP_FENCE_ATTEMPT")
	}
}
