package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stringFixture236(t *testing.T) (string, Snapshot, Finding) {
	t.Helper()
	row := capturedRuntime234(t)[1]
	dir := t.TempDir()
	for n, f := range row.Files {
		if Hash(f.Bytes) != f.SHA {
			t.Fatal("original bytes")
		}
		if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
			t.Fatal(e)
		}
	}
	s := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	return dir, s.source, row.Report.Findings[0]
}
func TestV236ActualUnspecifiedAlternativeFailsWhileLegacyKeepsOldGrade(t *testing.T) {
	_, s, f := stringFixture236(t)
	before := string(JSON(f))
	w := stringAdviceWitnesses236(s, f)
	if len(w) != 1 || w[0].Check != "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED" || w[0].Binding == nil || w[0].Binding.Parameter != "raw" || w[0].Quote != "规范化" {
		t.Fatal(string(JSON(w)))
	}
	if w[0].SourceDigest != s.Digest || w[0].TextSHA != Hash([]byte(f.Suggestion)) || f.Suggestion[w[0].Start:w[0].End] != w[0].Quote || before != string(JSON(f)) {
		t.Fatal("binding/mutation")
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.StringAdvice236) != 1 || !contains236(plan.RequiredPatchFields, "suggestion") {
		t.Fatal(string(JSON(plan)))
	}
	s.stringAdvice236 = false
	if len(stringAdviceWitnesses236(s, f)) != 0 {
		t.Fatal("legacy changed")
	}
}
func contains236(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}
func TestV236ExpressionProofDoesNotBorrowCorrectPrimary(t *testing.T) {
	for _, row := range []struct{ name, text, status, check string }{
		{"identity", "规范化表达式为 `raw`，保留SDK错误检查。", "IDENTITY_PROVED", ""},
		{"identity_concat", "规范化表达式为 `\"\"+raw`，保留SDK错误检查。", "IDENTITY_PROVED", ""},
		{"trim", "规范化表达式为 `strings.TrimSpace(raw)`，保留SDK错误检查。", "NON_IDENTITY_COUNTEREXAMPLE", "ADVICE_STRING_TRANSFORMATION_NOT_IDENTITY"},
		{"unknown", "规范化表达式为 `custom(raw)`，保留SDK错误检查。", "UNRESOLVED", "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"},
		{"wrong_parameter", "规范化表达式为 `body`。", "UNRESOLVED", "ADVICE_STRING_TRANSFORMATION_UNRESOLVED"},
		{"primary_not_alternative", "主修复value:=raw，或者按声明允许的规范化。", "UNRESOLVED", "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, s, f := stringFixture236(t)
			f.Suggestion = row.text
			w := stringAdviceWitnesses236(s, f)
			if len(w) != 1 || w[0].Check != row.check || w[0].Proof.Status != row.status {
				t.Fatal(string(JSON(w)))
			}
		})
	}
}
func TestV236NegationCriticismAndSeparateRedesignAreNotCurrentAdvice(t *testing.T) {
	for _, text := range []string{"不要规范化。", "保持原样字节，不解析、不裁剪、不规范化。", "不应改为strings.TrimSpace(raw)。", "如果业务确需规范化，属于重新设计，需要单独业务审批。", "“规范化”并非修复建议。"} {
		_, s, f := stringFixture236(t)
		f.Suggestion = text
		if w := stringAdviceWitnesses236(s, f); len(w) != 0 {
			t.Fatal(text, string(JSON(w)))
		}
	}
}

func TestV236SourceObservationInBasisIsNotAProposedInputEdit(t *testing.T) {
	_, s, f := stringFixture236(t)
	f.Suggestion = "直接使用raw并保留SDK错误处理。"
	for _, basis := range []string{"原始源码使用strings.TrimSpace(raw)进行归一化，不同归一化结果会影响返回值。", "原始输入没有规范化。"} {
		if w := stringAdviceWitnesses236(s, f, basis); len(w) != 0 {
			t.Fatal(string(JSON(w)))
		}
	}
	if w := stringAdviceWitnesses236(s, f, "修复应使用raw，或者规范化。"); len(w) != 1 || w[0].Field != "basis" || w[0].Check != "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED" {
		t.Fatal(string(JSON(w)))
	}
}

func TestV236BridgePreservesCancellationAndRejectsForeignRequestContext(t *testing.T) {
	for _, mode := range []string{"cancelled", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			_, s, f := stringFixture236(t)
			f.Suggestion = "规范化表达式为 `raw`。"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.stringAdviceRequest236 = &stringAdviceRequest236{digest: s.Digest, ctx: ctx}
			want := "context canceled"
			if mode == "cancelled" {
				cancel()
			} else {
				s.stringAdviceRequest236.digest = "foreign"
				want = "SOURCE_ADVICE_REQUEST_CONTEXT_NOT_BOUND"
			}
			w := stringAdviceWitnesses236(s, f)
			if len(w) != 1 || w[0].Proof.Status != "UNRESOLVED" || w[0].Proof.Reason != want || w[0].Check != "ADVICE_STRING_TRANSFORMATION_UNRESOLVED" {
				t.Fatal(string(JSON(w)))
			}
		})
	}
}
func TestV236StaleBytesDigestForeignCategoryAndDisabledCannotSupplyWitness(t *testing.T) {
	for _, mode := range []string{"source_bytes", "policy_bytes", "digest", "category", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			_, s, f := stringFixture236(t)
			switch mode {
			case "digest":
				s.Digest = "wrong"
			case "category":
				f.Category = "CM-G05"
			case "disabled":
				s.stringAdvice236 = false
			default:
				for i := range s.Manifest.Files {
					v := &s.Manifest.Files[i]
					if mode == "source_bytes" && strings.HasSuffix(v.Path, ".go") || mode == "policy_bytes" && v.Path == "audit-policy.json" {
						v.Data = append(v.Data, ' ')
						break
					}
				}
			}
			if len(stringAdviceWitnesses236(s, f)) != 0 {
				t.Fatal(mode)
			}
		})
	}
}

func TestV236NegatedRedesignPermissionDoesNotExemptCurrentAlternative(t *testing.T) {
	for _, text := range []string{"规范化输入不需要单独业务审批。", "规范化输入不是重新设计。", "规范化输入无需另行审批。"} {
		_, s, f := stringFixture236(t)
		f.Suggestion = text
		if w := stringAdviceWitnesses236(s, f); len(w) != 1 || w[0].Check != "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED" {
			t.Fatal(text, string(JSON(w)))
		}
	}
}

func TestV236ReassignedOrEscapedParameterIsNotAnEntryIdentityProof(t *testing.T) {
	for _, prefix := range []string{`raw="changed";`, `pointer:=&raw;_ = pointer;`} {
		dir, _, _ := stringFixture236(t)
		p := filepath.Join(dir, "storage.go")
		raw, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		text := strings.Replace(string(raw), `prior:=cache;`, prefix+`prior:=cache;`, 1)
		if text == string(raw) {
			t.Fatal("fixture target")
		}
		if e = os.WriteFile(p, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
		session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
		if e = snapshotStage(context.Background(), session); e != nil {
			t.Fatal(e)
		}
		x := indexFlows211(session.source)
		var f Finding
		for _, fn := range x.allFunctions {
			if fn.decl.Name.Name == "persist" {
				f = Finding{Category: "CM-G03", Evidence: fn.unit.evidence(fn.decl), Suggestion: "规范化表达式为 `raw`。"}
			}
		}
		w := stringAdviceWitnesses236(session.source, f)
		if len(w) != 1 || w[0].Check != "ADVICE_STRING_TRANSFORMATION_UNRESOLVED" || w[0].Proof.Reason != "SOURCE_PARAMETER_REASSIGNMENT_SHADOWING_OR_ADDRESS_ESCAPE" {
			t.Fatal(string(JSON(w)))
		}
	}
}
func TestV236SameRunRequiresCorrectedActualSuggestion(t *testing.T) {
	row := capturedRuntime234(t)[1]
	dir, _, _ := stringFixture236(t)
	for _, mode := range []string{"correct", "suggestion_only", "repeat", "basis_only", "disabled", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			caller := func(ctx context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				calls++
				if calls <= 2 {
					raw := row.Report.Quality.Calls[calls-1].RawOutput
					if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
						tap(raw)
					}
					if e := json.Unmarshal([]byte(raw), out); e != nil {
						t.Fatal(e)
					}
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
				}
				data := in.(map[string]interface{})
				if !strings.Contains(string(JSON(data)), "ADVICE_STRING_TRANSFORMATION_UNSPECIFIED") {
					t.Fatal("missing exact feedback")
				}
				var prior ReviewOutput
				if e := json.Unmarshal([]byte(row.Report.Quality.Calls[1].RawOutput), &prior); e != nil || len(prior.Decisions) != 1 {
					t.Fatal("original decision required", e)
				}
				decision := prior.Decisions[0]
				if mode == "correct" || mode == "suggestion_only" {
					good := strings.Replace(row.Report.Findings[0].Suggestion, "（或按声明允许的检查后规范化）", "", 1)
					if good == row.Report.Findings[0].Suggestion {
						t.Fatal("actual alternative changed")
					}
					decision.Disposition = "revise"
					patch := *decision.Patch
					patch.Suggestion = &good
					decision.Patch = &patch
					if mode == "correct" {
						decision.Basis = strings.ReplaceAll(decision.Basis, "（或按声明允许的检查后规范化）", "")
					}
				}
				if mode == "basis_only" {
					decision.Basis = "原样使用raw并保留错误处理；不主张其他规范化。"
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{decision}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(string(JSON(out)))
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			q := Request{Path: dir, Project: "string236", Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: mode == "disabled", LegacyStringAdviceForEvaluation: mode == "legacy"}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, q, caller)
			if e != nil {
				t.Fatal(e)
			}
			want := "PARTIAL"
			count := 3
			if mode == "correct" || mode == "legacy" {
				want = "COMPLETE"
			}
			if mode == "legacy" || mode == "disabled" {
				count = 2
			}
			if r.Quality.Execution != want || calls != count || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal(mode, calls, r.Quality.Execution, string(JSON(r.Diagnostics)), string(JSON(r.Quality.ReviewRepair)))
			}
			if r.Quality.Calls[0].RawOutput != row.Report.Quality.Calls[0].RawOutput {
				t.Fatal("old original overwritten")
			}
		})
	}
}
