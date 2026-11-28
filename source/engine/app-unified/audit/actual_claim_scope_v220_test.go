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

type compInput220 struct {
	Block    int               `json:"block"`
	Case     string            `json:"case_id"`
	Issue    string            `json:"manual_issue"`
	Record   string            `json:"result_path"`
	SHA      string            `json:"result_sha256"`
	Path     string            `json:"source_path"`
	ReportID string            `json:"report_id"`
	Files    map[string]string `json:"files"`
}
type compWire220 struct{ attempts int64 }

func (w *compWire220) RoundTrip(*http.Request) (*http.Response, error) {
	atomic.AddInt64(&w.attempts, 1)
	return nil, fmt.Errorf("NORMATIVE_COMPOSITION_NO_HTTP")
}
func TestV220ActualClaimScope(t *testing.T) {
	root, plan, out := os.Getenv("AUDIT_PROJECT_ROOT"), os.Getenv("AUDIT_COMP_PLAN220"), os.Getenv("AUDIT_COMP_OUT220")
	if root == "" {
		t.Skip("actual219 fixtures require project root")
	}
	if plan == "" {
		plan = filepath.Join(root, "outputs/quality-v2.1.9-live-pair/claim-scope-red/20261104-185151-915314/plan.json")
	}
	if out == "" {
		out = filepath.Join(t.TempDir(), "observations.json")
	}
	raw, e := os.ReadFile(plan)
	var items []compInput220
	if e != nil || json.Unmarshal(raw, &items) != nil || len(items) != 5 {
		t.Fatal("TWO_GAPS_THREE_CONTROLS_REQUIRED")
	}
	fence := &compWire220{}
	prior := http.DefaultTransport
	http.DefaultTransport = fence
	defer func() { http.DefaultTransport = prior }()
	observations := []map[string]interface{}{}
	for _, item := range items {
		t.Run(fmt.Sprintf("%02d-%s-%s", item.Block, item.Case, item.Issue), func(t *testing.T) {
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
			consumed := 0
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
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: source, Project: item.Case, Version: "normative-composition220", Mode: "audit", Model: config}, caller)
			if err != nil || r.Quality == nil {
				t.Fatal("WORKFLOW", err)
			}
			obs := map[string]interface{}{"block": item.Block, "case_id": item.Case, "issue": item.Issue, "original_execution": original.Quality.Execution, "current_execution": r.Quality.Execution, "recorded_stages_consumed": consumed, "unavailable_stages": missing, "actual_provider_requests": 0, "report": r}
			switch item.Issue {
			case "HISTORY_EXPRESSION_POSITION_CRITICISM_FALSE_POSITIVE":
				if r.Quality.Execution != "COMPLETE" || len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Preconditions, "后缀") || strings.Contains(r.Findings[0].Preconditions, "均含历史前缀") || used["candidate_review_repair"] {
					t.Error("CORRECT_EXPRESSION_POSITION_CRITICISM_STILL_REJECTED")
				}
			case "MODULAR_UNIVERSAL_MISSING_ORIGINAL_RANGE_SCOPE":
				if r.Quality.Execution == "COMPLETE" || !strings.Contains(string(JSON(r.Quality)), "SOURCE_MODULAR_RESIDUE_NOT_BUSINESS_VIOLATION") {
					t.Error("IN_RANGE_WITNESS_NOT_BLOCKING_UNQUALIFIED_UNIVERSAL_REASON_AND_BASIS")
				}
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
	if e := AtomicWrite(out, JSON(map[string]interface{}{"observations": observations, "forbidden_http_attempts": atomic.LoadInt64(&fence.attempts), "new_provider_requests": 0, "scope": "New finite claim-scope requirements only. Original scores/raw/final reports unchanged. Missing future correction text is never invented."})); e != nil {
		t.Fatal(e)
	}
	if atomic.LoadInt64(&fence.attempts) != 0 {
		t.Error("HTTP_FENCE_ATTEMPT")
	}
}
