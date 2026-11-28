package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func fixtureFields229(t *testing.T, row capturedBusiness227, actual bool) (string, Snapshot, BusinessCheck, BusinessDecision, []BusinessCheck, error) {
	t.Helper()
	dir, s, c := materializeBusiness227(t, row, false)
	d := row.Proposal
	if actual {
		raw, err := os.ReadFile("testdata/v229/actual228-field-failure.json")
		if err != nil || Hash(raw) != "e4cf4878cc0ed558698af0b88e5d021f68975176400971758cea69947e3896bb" {
			t.Fatal("actual228 fixture changed", err)
		}
		var f struct {
			Raw string `json:"third_raw_output"`
		}
		var out ReviewOutput
		if json.Unmarshal(raw, &f) != nil || json.Unmarshal([]byte(f.Raw), &out) != nil || len(out.BusinessDecisions) != 1 {
			t.Fatal("actual228 decode")
		}
		d = out.BusinessDecisions[0]
	}
	checked, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
	if err == nil || len(checked) != 1 || len(checked[0].QualityClaims227) == 0 {
		t.Fatal("missing source-bound initial failure")
	}
	return dir, s, c, d, checked, err
}
func replyFields229(plan *BusinessFieldRepairPlan229, row capturedBusiness227) BusinessFieldRepairOutput229 {
	result := BusinessFieldRepairOutput229{SourceDigest: plan.SourceDigest, PlanDigest: Hash(JSON(plan)), Corrections: []BusinessFieldCorrection229{}}
	good := correctedBusiness227(row)
	for _, p := range plan.Items {
		x := BusinessFieldCorrection229{CheckID: p.CheckID, OriginalDecisionDigest: p.OriginalDecisionDigest, Disposition: p.SourceSupportedDisposition, EvidenceIDs: append([]string{}, p.CopyExactIdentifiers.EvidenceIDs...), CauseIDs: append([]string{}, p.CopyExactIdentifiers.CauseIDs...), RepairActions: append([]string{}, p.CopyExactIdentifiers.RepairActions...), Edits: []BusinessFieldEdit229{}}
		for _, field := range p.Targets {
			text, _ := businessFieldText229(good, field.Field)
			x.Edits = append(x.Edits, BusinessFieldEdit229{field.Field, field.OriginalTextDigest, text})
		}
		result.Corrections = append(result.Corrections, x)
	}
	return result
}
func TestV229SourceBoundPlanTargetsAndActual228Contradiction(t *testing.T) {
	for _, tc := range []struct {
		name   string
		row    int
		actual bool
	}{{"marker_order", 0, false}, {"sdk_errors", 1, false}, {"actual228_append_contradiction", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			row := capturedRows227(t)[tc.row]
			_, s, c, first, checked, _ := fixtureFields229(t, row, tc.actual)
			selected := map[string]bool{c.ID: true}
			plan, ids, err := buildBusinessFieldPlan229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, selected)
			if err != nil || len(plan.Items) != 1 || len(plan.Items[0].Targets) != 1 || plan.SourceDigest != s.Digest || plan.IdentifierPlanDigest != Hash(JSON(ids)) {
				t.Fatalf("unbound plan %s %v", JSON(plan), err)
			}
			target := plan.Items[0].Targets[0]
			old, _ := businessFieldText229(first, target.Field)
			if target.PreviousText != old || target.OriginalTextDigest != Hash([]byte(old)) || len(target.RejectedAssertions) == 0 {
				t.Fatal("field prior/witness not exact")
			}
			if tc.row == 1 {
				paths := plan.Items[0].SuccessPaths
				if len(paths) != 1 || len(paths[0].RequiredNilErrors) != 3 || len(paths[0].UnconstrainedErrors) != 0 {
					t.Fatal("typed SDK conditions absent", string(JSON(paths)))
				}
			}
			out := replyFields229(plan, row)
			before := string(JSON(first))
			merged, changes, e := mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, selected, plan, out)
			if e != nil || len(merged) != 1 || len(changes) != 1 || string(JSON(first)) != before {
				t.Fatal("field merge/prior immutability", e)
			}
			for _, field := range []string{"basis", "preconditions", "suggestion"} {
				a, _ := businessFieldText229(first, field)
				b, _ := businessFieldText229(merged[0], field)
				if (a != b) != (field == target.Field) {
					t.Fatal("unplanned field changed", field)
				}
			}
			final, e := applyBusinessReview(s, []BusinessCheck{c}, merged, sdkReference(s))
			if e != nil || final[0].Status == "UNRESOLVED" {
				t.Fatal("valid replacement not accepted", e, string(JSON(final)))
			}
			if changes[0].BeforeDigest != target.OriginalTextDigest || changes[0].AfterDigest == changes[0].BeforeDigest {
				t.Fatal("change evidence missing")
			}
		})
	}
}
func TestV229RejectStaleForeignIncompleteAndUnchangedEdits(t *testing.T) {
	for _, kind := range []string{"source_digest", "plan_digest", "prior_digest", "field_digest", "unknown_check", "unknown_field", "missing_edit", "extra_edit", "duplicate_check", "wrong_disposition", "wrong_evidence", "wrong_cause", "wrong_action", "null_empty_arrays", "unchanged", "empty", "too_long", "unresolved", "mutated_plan", "mutated_source", "mutated_prior", "mutated_feedback"} {
		t.Run(kind, func(t *testing.T) {
			row := capturedRows227(t)[1]
			_, s, c, first, checked, _ := fixtureFields229(t, row, true)
			selected := map[string]bool{c.ID: true}
			original := []BusinessCheck{c}
			prior := []BusinessDecision{first}
			plan, _, e := buildBusinessFieldPlan229(s, original, prior, checked, selected)
			if e != nil {
				t.Fatal(e)
			}
			out := replyFields229(plan, row)
			x := &out.Corrections[0]
			switch kind {
			case "source_digest":
				out.SourceDigest = "fake"
			case "plan_digest":
				out.PlanDigest = "fake"
			case "prior_digest":
				x.OriginalDecisionDigest = "fake"
			case "field_digest":
				x.Edits[0].OriginalTextDigest = "fake"
			case "unknown_check":
				x.CheckID = "foreign"
			case "unknown_field":
				x.Edits[0].Field = "basis"
			case "missing_edit":
				x.Edits = nil
			case "extra_edit":
				x.Edits = append(x.Edits, x.Edits[0])
			case "duplicate_check":
				out.Corrections = append(out.Corrections, *x)
			case "wrong_disposition":
				x.Disposition = "candidate_violation"
			case "wrong_evidence":
				x.EvidenceIDs = []string{"foreign"}
			case "wrong_cause":
				x.CauseIDs = []string{"BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION:preconditions"}
			case "wrong_action":
				x.RepairActions = []string{"rewrite preconditions"}
			case "null_empty_arrays":
				x.CauseIDs = nil
			case "unchanged":
				x.Edits[0].Replacement = plan.Items[0].Targets[0].PreviousText
			case "empty":
				x.Edits[0].Replacement = " "
			case "too_long":
				x.Edits[0].Replacement = strings.Repeat("a", 7201)
			case "unresolved":
				x.Disposition = "unresolved"
				x.Edits = []BusinessFieldEdit229{}
			case "mutated_plan":
				plan.Items[0].Targets[0].PreviousText = "fake"
				out.PlanDigest = Hash(JSON(plan))
			case "mutated_source":
				s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
			case "mutated_prior":
				prior[0].Preconditions = "fake"
			case "mutated_feedback":
				checked[0].QualityClaims227[0].Code = "fake"
			}
			merged, changes, e := mergeBusinessFieldOutput229(s, original, prior, checked, selected, plan, out)
			if e == nil || merged != nil || changes != nil {
				t.Fatal("invalid replacement was merged", kind, e)
			}
		})
	}
}
func TestV229MultipleFieldsRequireCompleteUniqueTargets(t *testing.T) {
	row := capturedRows227(t)[0]
	_, s, c, first, _, _ := fixtureFields229(t, row, false)
	first.Basis += " \u7f3a\u5931\u952e\u4f1a\u5bfc\u81f4panic\uff0c\u56e0\u6b64\u5fc5\u987b\u62d2\u7edd\u3002"
	checked, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{first}, sdkReference(s))
	if e == nil {
		t.Fatal("two-field control not gated")
	}
	selected := map[string]bool{c.ID: true}
	plan, _, e := buildBusinessFieldPlan229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, selected)
	if e != nil || len(plan.Items[0].Targets) != 2 {
		t.Fatal("multiple targets missing", e, string(JSON(plan)))
	}
	out := replyFields229(plan, row)
	out.Corrections[0].Edits[0], out.Corrections[0].Edits[1] = out.Corrections[0].Edits[1], out.Corrections[0].Edits[0]
	merged, changes, e := mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, selected, plan, out)
	if e != nil || len(changes) != 2 {
		t.Fatal("valid unordered unique edits rejected", e)
	}
	if _, e = applyBusinessReview(s, []BusinessCheck{c}, merged, sdkReference(s)); e != nil {
		t.Fatal("multi-field rewrite failed", e)
	}
	out.Corrections[0].Edits[1] = out.Corrections[0].Edits[0]
	if _, _, e = mergeBusinessFieldOutput229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, selected, plan, out); e == nil {
		t.Fatal("duplicate field licensed missing target")
	}
}
func TestV229SameRunStrictMergePreservesRejectedTextAndApproval(t *testing.T) {
	for _, row := range capturedRows227(t)[:2] {
		for _, mode := range []string{"good", "append_contradiction", "unchanged", "wrong_id", "foreign_field", "stale_hash", "unresolved", "unknown_usage", "disabled"} {
			if mode == "append_contradiction" && row.Issue != "SUCCESS_ERROR_CONTRADICTION" {
				continue
			}
			t.Run(row.Issue+"/"+mode, func(t *testing.T) {
				dir, _, _ := materializeBusiness227(t, row, false)
				calls := 0
				third := ""
				var sentPlan *BusinessFieldRepairPlan229
				caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
					calls++
					u := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: mode != "unknown_usage"}
					if calls <= 2 {
						raw := row.Report.Quality.Calls[calls-1].RawOutput
						if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
							tap(raw)
						}
						return u, json.Unmarshal([]byte(raw), output)
					}
					if calls != 3 || prompt != businessFieldRepairPrompt229 {
						t.Fatal("wrong/unbounded field stage")
					}
					data := input.(map[string]interface{})
					sentPlan = data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
					if data["previous_business_decisions"] != nil || data["business_quality_failures227"] != nil || data["files"] == nil || data["business_field_repair_plan_sha256229"] != Hash(JSON(sentPlan)) {
						t.Fatal("focused field input lacks complete source or retains full prior output")
					}
					out := replyFields229(sentPlan, row)
					item := &out.Corrections[0]
					switch mode {
					case "append_contradiction":
						item.Edits[0].Replacement = sentPlan.Items[0].Targets[0].PreviousText + "; " + item.Edits[0].Replacement
					case "unchanged":
						item.Edits[0].Replacement = sentPlan.Items[0].Targets[0].PreviousText
					case "wrong_id":
						item.CauseIDs = []string{"BUSINESS_fake:preconditions"}
					case "foreign_field":
						item.Edits[0].Field = "category"
					case "stale_hash":
						item.Edits[0].OriginalTextDigest = "stale"
					case "unresolved":
						item.Disposition = "unresolved"
						item.Edits = []BusinessFieldEdit229{}
					}
					third = string(JSON(out))
					if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
						tap(third)
					}
					*output.(*BusinessFieldRepairOutput229) = out
					return u, nil
				}
				store := Store{Root: t.TempDir()}
				q := Request{Path: dir, Project: "field229", Mode: "audit", Model: qualityTestConfig(), DisableBusinessRepairForEvaluation: mode == "disabled"}
				report, e := runUnified(context.Background(), store, q, caller)
				want := "PARTIAL"
				if mode == "good" {
					want = "COMPLETE"
				}
				wantCalls := 3
				if mode == "unknown_usage" || mode == "disabled" {
					wantCalls = 2
				}
				if e != nil || calls != wantCalls || report.Quality.Execution != want {
					t.Fatal("execution/budget", mode, e, calls, report.Quality.Execution)
				}
				if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Quality.SourceExecuted || report.Gate != "REVIEW_REQUIRED" {
					t.Fatal("approval widened")
				}
				trace := report.Quality.BusinessRepair227
				if mode == "disabled" {
					if trace != nil {
						t.Fatal("disabled correction ran")
					}
					return
				}
				if trace == nil || trace.CallsAdded != wantCalls-2 || string(JSON(trace.InitialOutput[0])) != string(JSON(row.Proposal)) {
					t.Fatal("initial output or accounting lost")
				}
				if mode == "unknown_usage" {
					if trace.Status != "SKIPPED_UNCERTAIN_REQUEST_OUTCOME" || trace.FieldRepair229 != nil {
						t.Fatal("retried uncertain usage")
					}
					return
				}
				if trace.Output != nil || trace.FieldRepair229 == nil || trace.FieldRepair229.Output == nil || report.Quality.Calls[2].RawOutput != third {
					t.Fatal("field output mislabeled as full model decision or raw changed")
				}
				if mode == "good" {
					detail := trace.FieldRepair229
					if len(detail.Changes) != 1 || len(detail.Merged) != 1 || detail.PlanDigest != Hash(JSON(sentPlan)) {
						t.Fatal("field merge provenance missing")
					}
					for _, field := range []string{"basis", "preconditions", "suggestion"} {
						before, _ := businessFieldText229(row.Proposal, field)
						after, _ := businessFieldText229(detail.Merged[0], field)
						if field != detail.Changes[0].Field && before != after {
							t.Fatal("unaffected field rewritten")
						}
					}
				} else if mode == "append_contradiction" {
					if trace.Status != "FAILED_HOST_REVALIDATION" || !strings.Contains(trace.Error, "BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION") {
						t.Fatal("append-only contradiction approved")
					}
				}
				_, saved, e := store.Load(report.ID)
				var loaded Report
				if e != nil || json.Unmarshal(saved, &loaded) != nil || string(JSON(loaded.Quality.BusinessRepair227)) != string(JSON(trace)) {
					t.Fatal("saved field trace changed", e)
				}
			})
		}
	}
}
func TestV229StrictWireSchemaRejectsOldObjectsAndUnknownFields(t *testing.T) {
	row := capturedRows227(t)[1]
	_, s, c, first, checked, _ := fixtureFields229(t, row, true)
	plan, _, e := buildBusinessFieldPlan229(s, []BusinessCheck{c}, []BusinessDecision{first}, checked, map[string]bool{c.ID: true})
	if e != nil {
		t.Fatal(e)
	}
	good := replyFields229(plan, row)
	for _, kind := range []string{"valid", "old_full_object", "unknown_key", "duplicate_key"} {
		t.Run(kind, func(t *testing.T) {
			raw := string(JSON(good))
			switch kind {
			case "old_full_object":
				raw = string(JSON(ReviewOutput{BusinessDecisions: []BusinessDecision{correctedBusiness227(row)}}))
			case "unknown_key":
				raw = strings.TrimSuffix(strings.TrimSpace(raw), "}") + `,"extra":"foreign"}`
			case "duplicate_key":
				raw = strings.TrimSuffix(strings.TrimSpace(raw), "}") + `,"source_digest":"duplicate"}`
			}
			var requests int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&requests, 1)
				w.Header().Set("Content-Type", "application/json")
				w.Write(JSON(map[string]interface{}{"choices": []map[string]interface{}{{"finish_reason": "stop", "message": map[string]string{"content": raw}}}, "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 10}}))
			}))
			defer srv.Close()
			config := qualityTestConfig()
			config.Kind = "live"
			config.AllowLive = true
			config.Endpoint = srv.URL
			config.ProviderLabel = "local-offline-test"
			config.Key = "offline-not-provider-key"
			config.PriceSource = "offline-test-no-paid-request"
			config.transport209 = true
			config.structuredInput210 = true
			var out BusinessFieldRepairOutput229
			u, err := callQualityJSON(context.Background(), config, businessFieldRepairPrompt229, map[string]interface{}{"business_field_repair_plan229": plan}, &out)
			if (err == nil) != (kind == "valid") || atomic.LoadInt32(&requests) != 1 || u.Requests != 1 || u.Transport209 == nil || !u.Transport209.BodyClosed {
				t.Fatal("wire strictness/lifecycle", kind, err, requests)
			}
		})
	}
}
