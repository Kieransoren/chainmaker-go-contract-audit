package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestV233ActualMarkerAlternativeAndOriginalGrade(t *testing.T) {
	row := capturedContracts233(t)[1]
	_, s, c := inputSnapshot230(t, row, nil)
	d := row.Proposal
	before := string(JSON(d))
	out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
	if e == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(strings.Join(out[0].Checks, "|"), ambiguousMarkerCode233) {
		t.Fatal("ambiguous alternative accepted", e, string(JSON(out)))
	}
	w := out[0].QualityClaims227[0]
	if w.Code != ambiguousMarkerCode233 || w.Quote != "经非空校验的标识" || w.ProtectedInput230 != "" || w.Countermodel230["ticket"] != "" || w.SourceDigest != s.Digest || string(JSON(d)) != before {
		t.Fatal("unknown identifier guessed or raw changed", string(JSON(w)))
	}
	for _, ev := range w.Evidence {
		if ValidateEvidence(s, ev) != nil {
			t.Fatal("unbound source")
		}
	}
	s.sourceContracts233 = false
	old, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
	if e != nil || old[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal("original232 grade changed", e)
	}
}
func TestV233AlternativeScopesAndAdmissionCountermodels(t *testing.T) {
	row := capturedContracts233(t)[1]
	cases := []struct {
		name, text string
		blocked    bool
	}{
		{"actual", row.Proposal.Suggestion, true}, {"late_preserve", "写入非空标记，例如固定常量或经非空校验的标识，保留所有输入语义。", true}, {"constant_first", "写入常量作为标记或经过非空验证的标识。", true}, {"english", "Write a marker using a constant or a validated nonempty identifier.", true}, {"english_reversed", "Use marker value from a non-empty validated identifier.", true},
		{"constant", goodInputAdvice230, false}, {"no_marker", "诊断日志使用经非空校验的标识。", false}, {"negation", "不要使用经非空校验的标识作为标记；替换原值为常量。", false}, {"english_negation", "For the marker, do not use a validated nonempty identifier.", false}, {"quoted", "原建议“使用经非空校验的标识作为标记”不准确，应替换原标记为常量。", false}, {"approved", "只有另行业务批准收紧输入范围时，才可使用标记值为经非空校验的标识；默认替换原值为常量。", false}, {"late_approval", "写入标记可使用经非空校验的标识。若另行批准收紧输入范围时可再设计。", true}, {"negated_approval", "只有未另行业务批准收紧输入范围时，才可写入经非空校验的标识作为标记。", true}, {"derived", "将原标记替换为非空常量\"1\"，不拒绝空ticket/body。", false}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, s, c := inputSnapshot230(t, row, nil)
			d := row.Proposal
			d.Suggestion = tc.text
			w, _ := ambiguousMarkerInputChecks233(s, c, d)
			if (len(w) > 0) != tc.blocked {
				t.Fatal(tc.name, string(JSON(w)))
			}
		})
	}
	for _, mode := range []string{"source_guard", "renamed_payload", "stale_source", "wrong_requirement", "stale_cached_domain", "unresolved", "unsupported", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			var transform func(string) string
			if mode == "source_guard" {
				transform = func(s string) string {
					return strings.Replace(s, `seen,problem:=cm.Instance.GetState`, `if ticket==""{return cm.Error("empty")};seen,problem:=cm.Instance.GetState`, 1)
				}
			}
			if mode == "renamed_payload" {
				transform = func(s string) string { return strings.ReplaceAll(s, "body", "memo") }
			}
			_, s, c := inputSnapshot230(t, row, transform)
			d := row.Proposal
			d.ID = c.ID
			switch mode {
			case "stale_source":
				s.Digest = Hash([]byte("different"))
			case "wrong_requirement":
				c.Requirement.Namespace = "foreign"
			case "stale_cached_domain":
				c.MarkerInputDomain222 = &MarkerInputDomain222{Status: "NONEMPTY_IDENTIFIER_GUARD"}
			case "unresolved":
				d.Disposition = "unresolved"
			case "unsupported":
				c.SourceStatus = "UNSUPPORTED_FLOW"
			case "disabled":
				s.sourceContracts233 = false
			}
			w, _ := ambiguousMarkerInputChecks233(s, c, d)
			want := mode == "renamed_payload" || mode == "stale_cached_domain"
			if (len(w) > 0) != want {
				t.Fatal(mode, string(JSON(w)))
			}
		})
	}
}
func TestV233MarkerActualRunOneBoundFieldCorrection(t *testing.T) {
	row := capturedContracts233(t)[1]
	for _, mode := range []string{"good", "ambiguous_repeated", "wrong_prior", "disabled", "legacy232"} {
		t.Run(mode, func(t *testing.T) {
			dir, _, _ := inputSnapshot230(t, row, nil)
			calls := 0
			legacy := mode == "legacy232"
			caller := func(ctx context.Context, _ ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("more than one correction")
				}
				raw := ""
				if calls <= 2 {
					raw = row.Report.Quality.Calls[calls-1].RawOutput
				} else {
					data := input.(map[string]interface{})
					plan := data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229)
					if !strings.Contains(prompt, markerInputContract233) || len(plan.Items) != 1 || len(plan.Items[0].Targets) != 1 || plan.Items[0].Targets[0].Field != "suggestion" {
						t.Fatal("new field binding absent")
					}
					fixed := row
					fixed.Proposal.Suggestion = goodInputAdvice230
					reply := replyFields229(plan, fixed)
					if mode == "ambiguous_repeated" {
						reply.Corrections[0].Edits[0].Replacement = row.Proposal.Suggestion
					}
					if mode == "wrong_prior" {
						reply.Corrections[0].Edits[0].OriginalTextDigest = Hash([]byte("wrong"))
					}
					raw = string(JSON(reply))
				}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(raw)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal([]byte(raw), output)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "marker233", Mode: "audit", Model: qualityTestConfig(), LegacySourceContractsForEvaluation: legacy, DisableBusinessRepairForEvaluation: mode == "disabled"}, caller)
			want, count := "PARTIAL", 3
			if mode == "good" || legacy {
				want = "COMPLETE"
			}
			if legacy || mode == "disabled" {
				count = 2
			}
			if e != nil || calls != count || r.Quality.Execution != want {
				t.Fatal(mode, e, calls, r.Quality.Execution, string(JSON(r.Quality.BusinessRepair227)))
			}
			if mode == "good" {
				trace := r.Quality.BusinessRepair227
				if trace == nil || trace.FieldRepair229 == nil || len(trace.FieldRepair229.Changes) != 1 || r.Quality.BusinessChecks[0].Proposal.Suggestion != goodInputAdvice230 || trace.InitialOutput[0].Suggestion != row.Proposal.Suggestion {
					t.Fatal("original or exact replacement lost")
				}
			}
			if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
		})
	}
}
