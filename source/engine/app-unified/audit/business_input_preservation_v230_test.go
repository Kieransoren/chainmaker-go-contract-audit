package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func capturedInput230(t *testing.T) []capturedBusiness227 {
	t.Helper()
	raw, err := os.ReadFile("testdata/v230/actual229-input-preservation.json")
	if err != nil || Hash(raw) != "fcc260168d3e680f7a2a1c905db9a8fc12afa6e8ba4b96ebe9f9f33a8133a711" {
		t.Fatal("actual229 fixture drift", err)
	}
	var rows []capturedBusiness227
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("actual pair missing")
	}
	return rows
}
func inputSnapshot230(t *testing.T, row capturedBusiness227, transform func(string) string) (string, Snapshot, BusinessCheck) {
	t.Helper()
	dir := t.TempDir()
	for n, f := range row.Files {
		if Hash(f.Bytes) != f.SHA {
			t.Fatal("source fixture drift")
		}
		data := f.Bytes
		if transform != nil && strings.HasSuffix(n, ".go") {
			data = []byte(transform(string(data)))
		}
		if err := AtomicWrite(filepath.Join(dir, n), data); err != nil {
			t.Fatal(err)
		}
	}
	// Pin the historical230 protocol; latest default provenance has separate237 tests.
	session := &unifiedSession{q: Request{Path: dir, LegacyReplayOriginForEvaluation: true}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil || len(session.r.Quality.BusinessChecks) != 1 {
		t.Fatal("snapshot/check", err)
	}
	return dir, session.source, session.r.Quality.BusinessChecks[0]
}

const goodInputAdvice230 = `将原标记调用的值替换为非空常量：cm.Instance.PutState("issued_note",ticket,"1")；保留 body 为空或非空的首次接受行为、ticket 参数、note_payload 载荷与返回值、写前判重，以及全部 GetState/PutState 错误检查与传播。`

func TestV230Actual229AdviceFailureAndPairedDirection(t *testing.T) {
	rows := capturedInput230(t)
	for i, row := range rows {
		t.Run(row.Issue, func(t *testing.T) {
			_, s, c := inputSnapshot230(t, row, nil)
			out, err := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
			if i == 0 {
				if err == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(strings.Join(out[0].Checks, "|"), businessInputCode230+":suggestion") {
					t.Fatal("unsafe alternative accepted", err, string(JSON(out)))
				}
				w := out[0].QualityClaims227[0]
				if w.Policy != businessInputPolicy230 || w.ProtectedInput230 != "body" || w.Countermodel230["body"] != "" || w.Countermodel230["ticket"] == "" || w.Quote != "增加对标记值的非空校验" {
					t.Fatal("input/span not bound", string(JSON(w)))
				}
				for _, e := range w.Evidence {
					if ValidateEvidence(s, e) != nil {
						t.Fatal("unbound source evidence")
					}
				}
			} else if err != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
				t.Fatal("paired constant advice rejected", err, string(JSON(out)))
			}
			s.businessInputPreservation230 = false
			old, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{row.Proposal}, sdkReference(s))
			if e != nil || old[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || len(old[0].QualityClaims227) != 0 {
				t.Fatal("229 policy changed", e)
			}
		})
	}
}

func TestV230InputRestrictionLanguageAndAlternativeScopes(t *testing.T) {
	row := capturedInput230(t)[0]
	_, s, c := inputSnapshot230(t, row, nil)
	tests := []struct {
		name, text string
		blocked    bool
	}{
		{"actual", row.Proposal.Suggestion, true},
		{"marker_guard", "增加对标记值的非空校验，或将原标记值替换为非空常量。", true},
		{"parameter_guard", "新增对body的非空检查；保留其他错误处理。", true},
		{"reject_empty", "拒绝空body，保留其他错误处理。", true},
		{"reject_suffix", "不允许body为空串；随后写常量标记。", true},
		{"require_parameter", "要求body必须非空；保留SDK错误处理。", true},
		{"english_reject", "Reject empty body, or replace the original marker with a constant.", true},
		{"english_require", "Require body to be non-empty.", true},
		{"english_check", "Add a nonempty check on the original marker value.", true},
		{"english_ban_reject", "Do not reject empty body; replace the marker value.", false},
		{"english_ban_requirement", "Never require body to be non-empty.", false},
		{"double_negated_reject", "不是不拒绝空body。", true},
		{"go_guard", `if body=="" { return cm.Error("empty") }; 保留所有SDK错误处理。`, true},
		{"go_len", `if len(body)==0 { return cm.Error("empty") }; 保留所有SDK错误处理。`, true},
		{"constant_replacement", goodInputAdvice230, false},
		{"check_generated_constant", `先将原标记值替换为常量"1"，校验生成的标记非空，不拒绝空body。`, false},
		{"ban_guard", "不要增加对标记值的非空校验，应替换原值并保留空载荷接受。", false},
		{"ban_rejection", "不得拒绝空body，应替换标记值。", false},
		{"quoted_criticism", "原建议“增加对标记值的非空校验”不准确，应替换原标记值。", false},
		{"separate_approved_redesign", "只有另行业务批准收紧输入范围时，才可增加对标记值的非空校验；默认替换原标记值。", false},
		{"approval_different_sentence", "增加对标记值的非空校验。若另行批准修改业务范围，可再重新设计。", true},
		{"approval_after_restriction", "新增对body的非空检查，若另行批准收紧输入范围时可再设计其他接口。", true},
		{"negated_approval", "只有未另行业务批准收紧输入范围时，才可新增对body的非空检查。", true},
		{"unknown_other_parameter", "要求other必须非空。", false},
		{"input_return_error", "body非空时若PutState返回错误应传播。", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := row.Proposal
			d.Suggestion = tc.text
			w, _ := businessInputPreservationChecks230(s, c, d)
			if (len(w) > 0) != tc.blocked {
				t.Fatalf("want blocked%t got %s", tc.blocked, JSON(w))
			}
		})
	}
}

func TestV230InputCountermodelCannotBeSuppliedByProposalOrStaleCheck(t *testing.T) {
	row := capturedInput230(t)[0]
	for _, mode := range []string{"renamed_parameter", "source_guard", "wrong_policy", "stale_input_witness", "stale_source", "unsupported", "unresolved"} {
		t.Run(mode, func(t *testing.T) {
			var transform func(string) string
			if mode == "renamed_parameter" {
				transform = func(x string) string { return strings.ReplaceAll(x, "body", "memo") }
			}
			if mode == "source_guard" {
				transform = func(x string) string {
					return strings.Replace(x, `seen,problem:=cm.Instance.GetState`, `if body==""{return cm.Error("empty")};seen,problem:=cm.Instance.GetState`, 1)
				}
			}
			_, s, c := inputSnapshot230(t, row, transform)
			d := row.Proposal
			d.ID = c.ID
			d.EvidenceIDs = []string{c.ID}
			d.Suggestion = "新增对body的非空检查。"
			switch mode {
			case "renamed_parameter":
				d.Suggestion = "新增对memo的非空检查。"
			case "wrong_policy":
				c.Requirement.Namespace = "forged"
			case "stale_input_witness":
				var copy BusinessCheck
				json.Unmarshal(JSON(c), &copy)
				c = copy
				c.MarkerInputPath226.AdmittedInputs["body"] = "forged"
			case "stale_source":
				s.Digest = "stale"
			case "unsupported":
				c.SourceStatus = "UNSUPPORTED_FLOW"
			case "unresolved":
				d.Disposition = "unresolved"
			}
			w, _ := businessInputPreservationChecks230(s, c, d)
			if (len(w) > 0) != (mode == "renamed_parameter") {
				t.Fatal("source proof/cached proposal became authority", mode, string(JSON(w)))
			}
		})
	}
}

func TestV230SameRunCompatibilityRepairBudgetAndNoApproval(t *testing.T) {
	row := capturedInput230(t)[0]
	for _, mode := range []string{"good", "append_unsafe", "wrong_ids", "disabled", "legacy229", "unknown_usage", "transport_error"} {
		t.Run(mode, func(t *testing.T) {
			dir, _, _ := inputSnapshot230(t, row, nil)
			calls := 0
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
					t.Fatal("unbounded/wrong repair")
				}
				if mode == "transport_error" {
					return u, errors.New("MODEL_HTTP_TEST_FAILURE")
				}
				data := input.(map[string]interface{})
				plan := data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
				if len(plan.Items) != 1 || len(plan.Items[0].Targets) != 1 || plan.Items[0].Targets[0].Field != "suggestion" || plan.Items[0].Targets[0].RejectedAssertions[0].ProtectedInput230 != "body" {
					t.Fatal("repair not source/field bound")
				}
				fixed := row
				fixed.Proposal.Suggestion = goodInputAdvice230
				reply := replyFields229(plan, fixed)
				if mode == "append_unsafe" {
					reply.Corrections[0].Edits[0].Replacement = row.Proposal.Suggestion + " " + goodInputAdvice230
				}
				if mode == "wrong_ids" {
					reply.Corrections[0].CauseIDs = []string{"validation_error_not_source_cause"}
				}
				raw := string(JSON(reply))
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(raw)
				}
				*output.(*BusinessFieldRepairOutput229) = reply
				return u, nil
			}
			q := Request{Path: dir, Project: "input230", Mode: "audit", Model: qualityTestConfig(), LegacyReplayOriginForEvaluation: true, DisableBusinessRepairForEvaluation: mode == "disabled", LegacyBusinessInputPreservationForEvaluation: mode == "legacy229"}
			report, e := runUnified(context.Background(), Store{Root: t.TempDir()}, q, caller)
			want := "PARTIAL"
			if mode == "good" || mode == "legacy229" {
				want = "COMPLETE"
			}
			wantCalls := 3
			if mode == "disabled" || mode == "legacy229" || mode == "unknown_usage" {
				wantCalls = 2
			}
			if e != nil || report.Quality.Execution != want || calls != wantCalls {
				t.Fatal("quality/budget", mode, e, report.Quality.Execution, calls, string(JSON(report.Quality.BusinessChecks)), string(JSON(report.Quality.BusinessRepair227)))
			}
			if report.Quality.Semantics != "UNREVIEWED" || report.Quality.FixVerification != "NOT_TESTED" || report.Gate != "REVIEW_REQUIRED" || report.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
			trace := report.Quality.BusinessRepair227
			if mode == "legacy229" || mode == "disabled" {
				if trace != nil {
					t.Fatal("repair ran disabled/legacy")
				}
				return
			}
			if trace == nil || len(trace.InitialOutput) != 1 || string(JSON(trace.InitialOutput[0])) != string(JSON(row.Proposal)) {
				t.Fatal("initial prose lost")
			}
			if mode == "good" && (trace.FieldRepair229 == nil || len(trace.FieldRepair229.Changes) != 1 || report.Quality.BusinessChecks[0].Proposal.Suggestion != goodInputAdvice230) {
				t.Fatal("model field text not merged exactly")
			}
		})
	}
}

func TestV230IdentifierPreservationListDoesNotBecomeMarkerAlternative(t *testing.T) {
	row := capturedInput230(t)[0]
	_, s, c := inputSnapshot230(t, row, nil)
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"preserve_list", goodInputAdvice230, false},
		{"preserve_identifier", `将原标记值替换为非空常量"1"；保留body接受范围、ticket参数、读写错误传播。`, false},
		{"later_marker_verb", `将原标记值替换为非空常量"1"；保留错误传播，使用ticket参数作为标记。`, true},
		{"identifier_marker_alternative", `将原标记值写入非空常量"1"或ticket，保留读写错误传播。`, true},
		{"list_marker_suffix", `写入非空常量"1"；保留错误传播、ticket作为标记，保留读写错误检查。`, true},
		{"actual_call_still_checked", `将原标记替换为cm.Instance.PutState("issued_note",ticket,ticket)；保留错误传播、ticket参数。`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := row.Proposal
			d.Suggestion = tc.text
			_, checks := checkMarkerAdvice222(s, c, d)
			if (len(checks) > 0) != tc.blocked {
				t.Fatal("wrong marker/value scope", tc.blocked, checks)
			}
		})
	}
}
