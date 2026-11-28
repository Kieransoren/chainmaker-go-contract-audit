package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func capturedReplacement231(t *testing.T) capturedBusiness227 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v231/actual230-replacement-false-rejection.json")
	if e != nil || Hash(raw) != "108647d531f63c0ca0056e5d080ea41ccc23980793468228ac342994a4b343bc" {
		t.Fatal("actual correction fixture drift", e)
	}
	var row capturedBusiness227
	if json.Unmarshal(raw, &row) != nil || len(row.Report.Quality.Calls) != 3 {
		t.Fatal("actual correction missing")
	}
	return row
}

const oldMarker231 = `cm.Instance.PutState("issued_note",ticket,body)`
const newMarker231 = `cm.Instance.PutState("issued_note",ticket,"1")`

func TestV231Actual230SourceReplacementRetainsWholeProseAndTargetCheck(t *testing.T) {
	row := capturedReplacement231(t)
	_, s, c := inputSnapshot230(t, row, nil)
	out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if e != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || out[0].Proposal.Suggestion != row.Proposal.Suggestion {
		t.Fatal("correct actual replacement not accepted verbatim", e, string(JSON(out)))
	}
	w := out[0].MarkerAdvice222
	if len(w) != 2 || w[0].Status != "ORIGINAL_SOURCE_IN_EXPLICIT_REPLACEMENT" || w[1].Status != "PROVED_NONEMPTY_IN_BOUND_DOMAIN" || w[0].Replacement231 == nil {
		t.Fatal("left/right roles not explicit", string(JSON(w)))
	}
	role := w[0].Replacement231
	text := row.Proposal.Suggestion
	if role.SourceSpan.Quote != oldMarker231 || role.TargetSpan.Quote != newMarker231 || role.MinimumLength != 1 || role.TargetValue != `"1"` || role.SourceDigest != s.Digest || role.SuggestionDigest != Hash([]byte(text)) || role.CheckID != c.ID {
		t.Fatal("role binding", string(JSON(role)))
	}
	if text[role.SourceSpan.Start:role.SourceSpan.End] != role.SourceSpan.Quote || text[role.TargetSpan.Start:role.TargetSpan.End] != role.TargetSpan.Quote || ValidateEvidence(s, role.OriginalWrite) != nil {
		t.Fatal("span/source binding lost")
	}
	s.businessMarkerReplacement231 = false
	legacy, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
	if err == nil || legacy[0].Status != "UNRESOLVED" || legacy[0].MarkerAdvice222[0].Status != "COUNTEREXAMPLE_EMPTY_MARKER" {
		t.Fatal("original230 refusal changed")
	}
}
func TestV231ReplacementRolesLanguageAndMalformedControls(t *testing.T) {
	row := capturedReplacement231(t)
	_, s, c := inputSnapshot230(t, row, nil)
	for _, tc := range []struct {
		name, text string
		role       bool
		blocked    bool
	}{
		{"actual", row.Proposal.Suggestion, true, false},
		{"chinese_ba", "把 " + oldMarker231 + " 替换为 " + newMarker231 + "，保留全部错误处理。", true, false},
		{"chinese_jiang", "将 " + oldMarker231 + " 改为 " + newMarker231 + "。", true, false},
		{"quoted_calls", "将 `" + oldMarker231 + "` 替换成 `" + newMarker231 + "`。", true, false},
		{"english", "Replace " + oldMarker231 + " with " + newMarker231 + ".", true, false},
		{"canonical_whitespace", "将 cm.Instance.PutState(\"issued_note\", ticket, body) 替换为 " + newMarker231 + "。", true, false},
		{"nonempty_concat", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",ticket,"1"+body)。`, true, false},
		{"foreign_old", "将 cm.Instance.PutState(\"issued_note\",ticket,missing) 改为 " + newMarker231 + "。", false, true},
		{"different_namespace", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("other",ticket,"1")。`, false, true},
		{"business_write_not_marker", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("note_payload","head",body)。`, false, true},
		{"different_identifier", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",other,"1")。`, false, true},
		{"literal_identifier", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note","head","1")。`, false, true},
		{"empty_target", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",ticket,"")。`, false, true},
		{"input_target", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",ticket,ticket)。`, false, true},
		{"unknown_target", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",ticket,hash(body))。`, false, true},
		{"missing_target_arg", "将 " + oldMarker231 + ` 改为 cm.Instance.PutState("issued_note",ticket)。`, false, true},
		{"different_sdk_alias", "将 " + oldMarker231 + ` 改为 other.Instance.PutState("issued_note",ticket,"1")。`, false, true},
		{"no_intro", oldMarker231 + " 替换为 " + newMarker231 + "。", false, true},
		{"no_connector", "将 " + oldMarker231 + "；随后写入 " + newMarker231 + "。", false, true},
		{"ban", "不要把 " + oldMarker231 + " 替换为 " + newMarker231 + "。", false, true},
		{"bare_negative", "不把 " + oldMarker231 + " 替换为 " + newMarker231 + "。", false, true},
		{"english_ban", "Do not replace " + oldMarker231 + " with " + newMarker231 + ".", false, true},
		{"old_still_an_option", "保留 " + oldMarker231 + "，或将 " + oldMarker231 + " 改为 " + newMarker231 + "。", true, true},
		{"old_written_again", "将 " + oldMarker231 + " 改为 " + newMarker231 + "，随后执行 " + oldMarker231 + "。", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := row.Proposal
			d.Suggestion = tc.text
			w, checks := checkMarkerAdvice222(s, c, d)
			role := false
			for _, v := range w {
				role = role || v.Replacement231 != nil
			}
			if role != tc.role || (len(checks) > 0) != tc.blocked {
				t.Fatal("role/target scope", tc.role, tc.blocked, string(JSON(w)), checks)
			}
		})
	}
}
func TestV231ReplacementNeverTrustsStaleSourceOrDomain(t *testing.T) {
	row := capturedReplacement231(t)
	for _, mode := range []string{"source_digest", "policy", "evidence", "marker_input", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			_, s, c := inputSnapshot230(t, row, nil)
			var clone BusinessCheck
			json.Unmarshal(JSON(c), &clone)
			c = clone
			switch mode {
			case "source_digest":
				s.Digest = "stale"
			case "policy":
				c.Requirement.Namespace = "foreign"
			case "evidence":
				c.Evidence.Quote = "forged"
			case "marker_input":
				c.MarkerInputPath226.AdmittedInputs["body"] = "not empty"
			case "unsupported":
				c.SourceStatus = "UNSUPPORTED_FLOW"
			}
			w, _ := checkMarkerAdvice222(s, c, row.Proposal)
			for _, v := range w {
				if v.Replacement231 != nil {
					t.Fatal("stale source became role proof")
				}
			}
		})
	}
}
func TestV231ExactActualSameRunFieldRepairAndOriginal230Refusal(t *testing.T) {
	row := capturedReplacement231(t)
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "current231", true: "legacy230"}[legacy], func(t *testing.T) {
			dir, _, _ := inputSnapshot230(t, row, nil)
			calls := 0
			caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("extra correction request")
				}
				raw := row.Report.Quality.Calls[calls-1].RawOutput
				if calls == 3 {
					data := input.(map[string]interface{})
					plan := data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
					var actual BusinessFieldRepairOutput229
					json.Unmarshal([]byte(raw), &actual)
					if Hash(JSON(plan)) != actual.PlanDigest {
						t.Fatal("changed actual correction request plan")
					}
				}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(raw)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal([]byte(raw), output)
			}
			// Exact original230/231 tape hashes retain the pre237 metadata and prompt.
			report, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "replacement231", Mode: "audit", Model: qualityTestConfig(), LegacyReplayOriginForEvaluation: true, LegacyMarkerReplacementForEvaluation: legacy}, caller)
			want := "COMPLETE"
			if legacy {
				want = "PARTIAL"
			}
			if e != nil || calls != 3 || report.Quality.Execution != want {
				t.Fatal("same-run budget/result", e, calls, report.Quality.Execution)
			}
			if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Gate != "REVIEW_REQUIRED" || report.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
			trace := report.Quality.BusinessRepair227
			if trace == nil || trace.CallsAdded != 1 || len(trace.FieldRepair229.Changes) != 1 || report.Quality.BusinessChecks[0].Proposal.Suggestion != row.Proposal.Suggestion || report.Quality.Calls[2].RawOutput != row.Report.Quality.Calls[2].RawOutput {
				t.Fatal("original/model/merge text modified")
			}
			if !legacy && !strings.Contains(string(JSON(report.Quality.BusinessChecks)), "ORIGINAL_SOURCE_IN_EXPLICIT_REPLACEMENT") {
				t.Fatal("source role missing from saved report")
			}
		})
	}
}
