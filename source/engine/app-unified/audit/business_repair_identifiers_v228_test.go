package audit

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func checkedIdentifierFixture228(t *testing.T, row capturedBusiness227) (Snapshot, BusinessCheck, []BusinessCheck) {
	t.Helper()
	_, s, c := materializeBusiness227(t, row, false)
	checked, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if err == nil || len(checked) != 1 || len(checked[0].QualityClaims227) == 0 {
		t.Fatal("fixture lacks original bound prose failure")
	}
	return s, c, checked
}
func TestV228CanonicalIdentifiersAndExplicitArrays(t *testing.T) {
	for _, row := range capturedRows227(t) {
		t.Run(row.Issue, func(t *testing.T) {
			s, c, checked := checkedIdentifierFixture228(t, row)
			p, e := businessRepairIdentifierPlan228(s, []BusinessCheck{c}, checked, map[string]bool{c.ID: true})
			// The captured225 missing-map advice came from an unsupported marker-only
			// shape under its original policy. Prose feedback cannot license repair.
			if c.SourceStatus == "UNSUPPORTED_FLOW" {
				if e == nil || p != nil {
					t.Fatal("unsupported source licensed identifier plan")
				}
				return
			}
			if e != nil || p == nil || len(p.Items) != 1 || p.SourceDigest != s.Digest || p.Policy != businessRepairIdentifierPolicy228 {
				t.Fatalf("plan %s %v", JSON(p), e)
			}
			x := p.Items[0]
			if x.CheckID != c.ID || !reflect.DeepEqual(x.CopyExactIdentifiers.EvidenceIDs, []string{c.ID}) || len(x.ProseQualityDiagnosticCodes) == 0 {
				t.Fatal("namespaces missing")
			}
			ids, actions := []string{}, []string{}
			seen := map[string]bool{}
			for _, c := range c.Causes {
				ids = append(ids, c.ID)
				if !seen[c.Repair] {
					seen[c.Repair] = true
					actions = append(actions, c.Repair)
				}
			}
			if !reflect.DeepEqual(x.CopyExactIdentifiers.CauseIDs, ids) || !reflect.DeepEqual(x.CopyExactIdentifiers.RepairActions, actions) {
				t.Fatal("not canonical IDs/actions")
			}
			if c.SourceStatus == "GUARD_AND_MARKER_PRESENT" && (x.SourceSupportedDisposition != "source_consistent" || len(ids) != 0 || len(actions) != 0) {
				t.Fatal("safe source fabricated repair")
			}
			raw := JSON(x.CopyExactIdentifiers)
			var encoded map[string]json.RawMessage
			if json.Unmarshal(raw, &encoded) != nil {
				t.Fatal("identifier encoding")
			}
			if len(ids) == 0 && (string(encoded["cause_ids"]) != "[]" || string(encoded["repair_actions"]) != "[]") {
				t.Fatal("empty arrays omitted or null", string(raw))
			}
			for _, code := range x.ProseQualityDiagnosticCodes {
				for _, id := range append(append([]string{}, ids...), actions...) {
					if id == code {
						t.Fatal("feedback used as source ID")
					}
				}
			}
			again, e := businessRepairIdentifierPlan228(s, []BusinessCheck{c}, checked, map[string]bool{c.ID: true})
			if e != nil || string(JSON(p)) != string(JSON(again)) {
				t.Fatal("nondeterministic plan")
			}
		})
	}
}
func TestV228RejectUnboundSourceAndFeedback(t *testing.T) {
	for _, kind := range []string{"disabled", "bytes", "digest", "policy", "cause", "evidence", "version", "status", "duplicate_original", "duplicate_checked", "foreign_selected", "empty_selected", "false_selected", "missing_proposal", "feedback_code", "feedback_quote", "feedback_digest", "no_feedback"} {
		t.Run(kind, func(t *testing.T) {
			s, c, checked := checkedIdentifierFixture228(t, capturedRows227(t)[0])
			original := []BusinessCheck{c}
			selected := map[string]bool{c.ID: true}
			switch kind {
			case "disabled":
				s.businessRepairNamespace228 = false
			case "bytes":
				s.Manifest.Files[0].Data = append(s.Manifest.Files[0].Data, ' ')
			case "digest":
				s.Digest = "fake"
			case "policy":
				s.Policy.Replays[c.Function] = ReplayRequirement{Identifier: "payload", Namespace: "foreign"}
			case "cause":
				original[0].Causes = append([]ReplayCause{}, c.Causes...)
				original[0].Causes[0].ID = "BUSINESS_fake:preconditions"
			case "evidence":
				copy := *c.Evidence
				copy.Quote = "fake"
				original[0].Evidence = &copy
			case "version":
				original[0].ToolVersion = "foreign"
			case "status":
				original[0].SourceStatus = "UNSUPPORTED_FLOW"
			case "duplicate_original":
				original = append(original, c)
			case "duplicate_checked":
				checked = append(checked, checked[0])
			case "foreign_selected":
				selected["foreign"] = true
			case "empty_selected":
				selected = map[string]bool{}
			case "false_selected":
				selected[c.ID] = false
			case "missing_proposal":
				checked[0].Proposal = nil
			case "feedback_code":
				checked[0].QualityClaims227[0].Code = "fake"
			case "feedback_quote":
				checked[0].QualityClaims227[0].Quote = "fake"
			case "feedback_digest":
				checked[0].QualityClaims227[0].TextDigest = "fake"
			case "no_feedback":
				checked[0].QualityClaims227 = nil
			}
			p, e := businessRepairIdentifierPlan228(s, original, checked, selected)
			if e == nil || p != nil {
				t.Fatal("unbound input licensed source IDs")
			}
		})
	}
}
func TestV228ActualBad227IdentifiersRemainRejected(t *testing.T) {
	raw, e := os.ReadFile("testdata/v228/namespace-failure.json")
	if e != nil || Hash(raw) != "fdbe3971bb6e56d9944f057be8951d6d98bc9e3d4b474bf6658b04830b86a727" {
		t.Fatal("actual fixture changed", e)
	}
	var fixture struct {
		Third string `json:"third_raw_output"`
	}
	var reply ReviewOutput
	if json.Unmarshal(raw, &fixture) != nil || json.Unmarshal([]byte(fixture.Third), &reply) != nil || len(reply.BusinessDecisions) != 1 {
		t.Fatal("actual response decode")
	}
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "default228", true: "legacy227"}[legacy], func(t *testing.T) {
			s, c, _ := checkedIdentifierFixture228(t, capturedRows227(t)[1])
			s.businessRepairNamespace228 = !legacy
			before := string(JSON(reply))
			out, e := applyBusinessReview(s, []BusinessCheck{c}, reply.BusinessDecisions, sdkReference(s))
			checks := strings.Join(out[0].Checks, "|")
			if e == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(checks, "BUSINESS_CAUSE_BINDING_MISMATCH") || !strings.Contains(checks, "BUSINESS_REPAIR_ALIGNMENT_MISMATCH") {
				t.Fatal("actual invalid IDs accepted")
			}
			if string(JSON(reply)) != before || string(JSON(out[0].Proposal)) != string(JSON(reply.BusinessDecisions[0])) {
				t.Fatal("silently cleaned model identifiers")
			}
		})
	}
}
func TestV228SameRunProtocolAndUnchangedGates(t *testing.T) {
	for _, row := range capturedRows227(t)[:2] {
		for _, mode := range []string{"corrected", "quality_id", "free_text_action", "still_bad"} {
			var baseline []string
			for _, legacy := range []bool{true, false} {
				t.Run(row.Issue+"/"+mode+"/"+map[bool]string{false: "default228", true: "legacy227"}[legacy], func(t *testing.T) {
					dir, _, _ := materializeBusiness227(t, row, false)
					calls := 0
					prefix := []string{}
					third := ""
					caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
						calls++
						u := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}
						if calls <= 2 {
							prefix = append(prefix, prompt+"\n"+string(JSON(input)))
							raw := row.Report.Quality.Calls[calls-1].RawOutput
							if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
								tap(raw)
							}
							return u, json.Unmarshal([]byte(raw), output)
						}
						if calls != 3 {
							t.Fatal("more than one correction")
						}
						data := input.(map[string]interface{})
						plan, present := data["business_repair_identifier_plan228"].(*BusinessRepairIdentifierPlan228)
						failures := data["business_quality_failures227"].([]map[string]interface{})
						if legacy {
							if prompt != businessRepairPrompt227 || present || failures[0]["all_initial_checks"] == nil || failures[0]["initial_validation_diagnostics_not_output_ids"] != nil {
								t.Fatal("227 request changed")
							}
						} else {
							if prompt != businessRepairPrompt227+businessRepairIdentifierPrompt228 || !present || plan == nil || len(plan.Items) != 1 || failures[0]["all_initial_checks"] != nil || failures[0]["initial_validation_diagnostics_not_output_ids"] == nil {
								t.Fatal("228 typed plan absent")
							}
						}
						d := correctedBusiness227(row)
						if !legacy {
							x := plan.Items[0].CopyExactIdentifiers
							d.EvidenceIDs = append([]string{}, x.EvidenceIDs...)
							d.CauseIDs = append([]string{}, x.CauseIDs...)
							d.RepairActions = append([]string{}, x.RepairActions...)
						}
						if mode == "quality_id" {
							d.CauseIDs = []string{"BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION:preconditions"}
						}
						if mode == "free_text_action" {
							d.RepairActions = []string{"将前提改为nil"}
						}
						if mode == "still_bad" {
							d = row.Proposal
						}
						result := ReviewOutput{Decisions: []ReviewDecision{}, BusinessDecisions: []BusinessDecision{d}}
						third = string(JSON(result))
						if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
							tap(third)
						}
						*output.(*ReviewOutput) = result
						return u, nil
					}
					store := Store{Root: t.TempDir()}
					r, e := runUnified(context.Background(), store, Request{LegacyBusinessFieldRepairForEvaluation: true, Path: dir, Project: "namespace228", Mode: "audit", Model: qualityTestConfig(), LegacyBusinessRepairNamespaceForEvaluation: legacy}, caller)
					want := "PARTIAL"
					if mode == "corrected" {
						want = "COMPLETE"
					}
					if e != nil || calls != 3 || r.Quality.Execution != want || len(r.Quality.Calls) != 3 {
						t.Fatal("execution/correction cap", e, calls, r.Quality.Execution)
					}
					if legacy {
						baseline = prefix
					} else if !reflect.DeepEqual(prefix, baseline) {
						t.Fatal("first two request inputs changed")
					}
					if r.SourceDigest != row.Report.SourceDigest || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted || r.Gate != "REVIEW_REQUIRED" {
						t.Fatal("approval widened")
					}
					trace := r.Quality.BusinessRepair227
					if trace == nil || trace.CallsAdded != 1 || (trace.IdentifierPlan228 != nil) == legacy || r.Quality.Calls[2].RawOutput != third {
						t.Fatal("trace/provenance missing")
					}
					if mode != "corrected" && trace.Status != "FAILED_HOST_REVALIDATION" {
						t.Fatal("bad content/IDs escaped gates", trace.Status)
					}
					_, saved, e := store.Load(r.ID)
					var loaded Report
					if e != nil || json.Unmarshal(saved, &loaded) != nil || string(JSON(loaded.Quality.BusinessRepair227)) != string(JSON(trace)) {
						t.Fatal("saved plan drifted")
					}
				})
			}
		}
	}
}

func TestV228UnsupportedOriginalPolicyDoesNotRequestCorrection(t *testing.T) {
	row := capturedRows227(t)[2]
	dir, _, c := materializeBusiness227(t, row, false)
	if c.SourceStatus != "UNSUPPORTED_FLOW" {
		t.Fatal("historical unsupported control drifted")
	}
	calls := 0
	caller := func(ctx context.Context, _ ModelConfig, _ string, _, out interface{}) (Usage, error) {
		calls++
		if calls > 2 {
			t.Fatal("unsupported source requested correction")
		}
		raw := row.Report.Quality.Calls[calls-1].RawOutput
		if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
			tap(raw)
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal([]byte(raw), out)
	}
	report, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "unsupported228", Mode: "audit", Model: qualityTestConfig(), LegacyReplayCoverageForEvaluation: true}, caller)
	if e != nil || calls != 2 || report.Quality.Execution != "PARTIAL" || report.Quality.BusinessRepair227 != nil {
		t.Fatal("unsupported repair widened", e, calls, report.Quality.Execution)
	}
}
