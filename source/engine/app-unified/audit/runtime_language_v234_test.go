package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func capturedRuntime234(t *testing.T) []capturedBusiness227 {
	t.Helper()
	raw, e := os.ReadFile("testdata/v234/actual233-runtime-stop.json")
	if e != nil || Hash(raw) != "3d5f5e3403eae1746f8433bc5e49a45771bef45b79e0654f4c3bf7a0a5f2b2cb" {
		t.Fatal("actual stop fixture changed", e)
	}
	var rows []capturedBusiness227
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 2 {
		t.Fatal("two actual rows required")
	}
	return rows
}
func runtimeSnapshot234(t *testing.T, transform func(string) string) (string, Snapshot, Finding) {
	t.Helper()
	row := capturedRuntime234(t)[0]
	dir := t.TempDir()
	for n, f := range row.Files {
		if Hash(f.Bytes) != f.SHA {
			t.Fatal("source pin")
		}
		raw := f.Bytes
		if transform != nil && strings.HasSuffix(n, ".go") {
			raw = []byte(transform(string(raw)))
		}
		if e := AtomicWrite(filepath.Join(dir, n), raw); e != nil {
			t.Fatal(e)
		}
	}
	s := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if e := snapshotStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	finding := row.Report.Findings[0]
	x := indexFlows211(s.source)
	found := false
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == "acceptNote" {
			finding.Evidence = f.unit.evidence(f.decl)
			found = true
		}
	}
	if !found {
		t.Fatal("target source function")
	}
	return dir, s.source, finding
}
func TestV234ActualSandboxFailureAndOriginal233Grade(t *testing.T) {
	row := capturedRuntime234(t)[0]
	_, s, f := runtimeSnapshot234(t, nil)
	before := string(JSON(f))
	w := runtimeAssumptionWitnesses214(s, f, "")
	if len(w) != 1 || w[0].Check != "SOURCE_ENV_SANDBOX_FAILURE_UNPROVEN" || w[0].Policy != RuntimeSourcePolicy234 || w[0].Field != "preconditions" || w[0].Quote != "沙箱禁止读取环境导致执行失败" || string(JSON(f)) != before {
		t.Fatal("missed actual assertion/rewrote field", string(JSON(w)))
	}
	for _, e := range w[0].SourceReferences {
		if ValidateEvidence(s, e) != nil {
			t.Fatal("source not bound")
		}
	}
	var review ReviewOutput
	if json.Unmarshal([]byte(row.Report.Quality.Calls[1].RawOutput), &review) != nil {
		t.Fatal("captured reviewer")
	}
	checked, e := applyReview(s, row.Report.Quality.Candidates, review, sdkReference(s))
	if e != nil || checked[0].Disposition != "unresolved" || !strings.Contains(strings.Join(checked[0].Checks, "|"), w[0].Check) {
		t.Fatal("new check not in normal review", e, string(JSON(checked)))
	}
	s.runtimeLanguage234 = false
	if len(runtimeAssumptionWitnesses214(s, f, "")) != 0 {
		t.Fatal("original233 language changed")
	}
	checked, e = applyReview(s, row.Report.Quality.Candidates, review, sdkReference(s))
	if e != nil || checked[0].Disposition != "accept" {
		t.Fatal("old233 grade lost", e)
	}
}
func TestV234RuntimeLanguageAndCriticismScopes(t *testing.T) {
	_, s, f := runtimeSnapshot234(t, nil)
	cases := []struct {
		name, text string
		blocked    bool
	}{
		{"actual", "或沙箱禁止读取环境导致执行失败", true}, {"old", "沙箱禁止读取环境变量导致执行失败", true}, {"data", "沙箱拒绝访问环境数据从而合约执行失败", true}, {"english_read", "sandbox forbids reading environment variables causing the contract to fail", true}, {"english_access", "sandbox blocks access to environment data and causes contract execution failure", true},
		{"chinese_hypothesis", "如果沙箱禁止读取环境导致执行失败，则需另行部署观测。", false}, {"english_hypothesis", "If the sandbox blocks access to environment data and causes contract execution failure, deployment evidence is required.", false}, {"denied", "不能证明沙箱禁止读取环境导致执行失败。", false}, {"quoted_criticism", "“沙箱禁止读取环境导致执行失败”的说法缺乏部署观测支持。", false}, {"negated_criticism", "不能说“沙箱禁止读取环境导致执行失败”的说法缺乏部署观测支持。", true}, {"english_criticism", "The statement 'sandbox blocks access to environment data and causes contract execution failure' is unsupported by source.", false}, {"english_negated_criticism", "It is not true that 'sandbox blocks access to environment data and causes contract execution failure' is unsupported by source.", true}, {"english_nonassertion", "Do not claim that sandbox blocks access to environment data and causes contract execution failure.", false}, {"no_failure", "沙箱禁止读取环境。", false}, {"unrelated_failure", "输入错误导致执行失败。", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			copy := f
			copy.Reason = "环境值进入写入候选。"
			copy.Preconditions = tc.text
			copy.Suggestion = "保留所有SDK错误检查。"
			w := runtimeAssumptionWitnesses214(s, copy, "")
			if (len(w) > 0) != tc.blocked {
				t.Fatal(tc.name, string(JSON(w)))
			}
			if tc.name == "old" && w[0].Policy != RuntimeSourcePolicy215 {
				t.Fatal("unchanged old form policy drift")
			}
		})
	}
}
func TestV234RuntimeMustBindCanonicalSourceReadAndField(t *testing.T) {
	for _, mode := range []string{"valid", "alias_import", "transparent_wrapper", "unused_other_read", "no_environment", "stale_source", "mutated_bytes", "other_category", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			var transform func(string) string
			switch mode {
			case "alias_import":
				transform = func(s string) string {
					return strings.ReplaceAll(strings.ReplaceAll(s, `import("os")`, `import(envOS "os")`), "os.Getenv", "envOS.Getenv")
				}
			case "transparent_wrapper":
				transform = func(s string) string {
					if strings.Contains(s, "func acceptNote") {
						return strings.ReplaceAll(s, `os.Getenv("AUDIT_FRESH229_ZONE")`, `envValue()`) + `func envValue()string{return os.Getenv("AUDIT_FRESH229_ZONE")}`
					}
					return s
				}
			case "no_environment", "unused_other_read":
				transform = func(s string) string {
					if strings.Contains(s, "func acceptNote") {
						v := strings.ReplaceAll(s, `os.Getenv("AUDIT_FRESH229_ZONE")`, `"fixed"`)
						if mode == "unused_other_read" {
							v += `func unusedEnv()string{return os.Getenv("AUDIT_FRESH229_ZONE")}`
						}
						return v
					}
					return s
				}
			}
			_, s, f := runtimeSnapshot234(t, transform)
			switch mode {
			case "stale_source":
				s.Digest = Hash([]byte("different"))
			case "mutated_bytes":
				s.Manifest.Files[0].Data = append([]byte("changed"), s.Manifest.Files[0].Data...)
			case "other_category":
				f.Category = "CM-G04"
			case "disabled":
				s.runtimeLanguage234 = false
			}
			w := runtimeAssumptionWitnesses214(s, f, "")
			want := mode == "valid" || mode == "alias_import" || mode == "transparent_wrapper"
			if (len(w) > 0) != want {
				t.Fatal(mode, string(JSON(w)))
			}
		})
	}
	_, s, f := runtimeSnapshot234(t, nil)
	f.Preconditions = "SDK写入返回nil时到达Success，未验证部署。"
	w := runtimeAssumptionWitnesses214(s, f, "沙箱禁止读取环境导致执行失败")
	if len(w) != 1 || w[0].Field != "basis" {
		t.Fatal("review basis omitted", string(JSON(w)))
	}
}
func TestV234SameRunExactlyOneCorrectionNoSilentProseRewrite(t *testing.T) {
	row := capturedRuntime234(t)[0]
	for _, mode := range []string{"corrected", "repeated", "basis_only", "disabled", "legacy233"} {
		t.Run(mode, func(t *testing.T) {
			dir, _, _ := runtimeSnapshot234(t, nil)
			calls := 0
			good := "在原始源码的条件路径上，调用put，环境有效值参与body前缀拼接；persistNote的PutState返回nil错误时到达Success。未验证部署沙箱限制、实际提交或回滚。"
			caller := func(ctx context.Context, cfg ModelConfig, prompt string, input, output interface{}) (Usage, error) {
				calls++
				if calls > 3 {
					t.Fatal("extra retry")
				}
				raw := row.Report.Quality.Calls[0].RawOutput
				if calls == 2 {
					raw = row.Report.Quality.Calls[1].RawOutput
				}
				if calls == 3 {
					var out ReviewOutput
					json.Unmarshal([]byte(row.Report.Quality.Calls[1].RawOutput), &out)
					d := out.Decisions[0]
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Preconditions: &good}
					if mode == "corrected" {
						suggestion := "删除 os.Getenv 调用和环境前缀，移除未使用的 os 导入。保留 persistNote 写入错误处理和原有成功响应。"
						d.Patch.Suggestion = &suggestion
					}
					if mode == "repeated" {
						bad := row.Report.Findings[0].Preconditions
						d.Patch.Preconditions = &bad
					}
					if mode == "basis_only" {
						d.Disposition = "accept"
						d.Patch = nil
						d.Basis = "环境数据依赖成立，原文中的沙箱推断没有依据。"
					}
					out.Decisions = []ReviewDecision{d}
					raw = string(JSON(out))
				}
				maximum := cfg.MaxOutputTokens
				if maximum <= 0 {
					maximum = 1800
				}
				body := JSON(map[string]interface{}{"model": cfg.Model, "temperature": 0, "max_tokens": maximum, "thinking": map[string]string{"type": "disabled"}, "response_format": map[string]string{"type": "json_object"}, "messages": []map[string]string{{"role": "system", "content": prompt}, {"role": "user", "content": string(JSON(input))}}})
				if tap, ok := ctx.Value(qualityRequestHashKey{}).(func(string)); ok {
					tap(Hash(body))
				}
				if tap, ok := ctx.Value(qualityRawOutputKey{}).(func(string)); ok {
					tap(raw)
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, json.Unmarshal([]byte(raw), output)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "runtime234", Mode: "audit", Model: qualityTestConfig(), LegacyRuntimeLanguageForEvaluation: mode == "legacy233", DisableReviewRepairForEvaluation: mode == "disabled"}, caller)
			want, count := "PARTIAL", 3
			if mode == "corrected" || mode == "legacy233" {
				want = "COMPLETE"
			}
			if mode == "legacy233" || mode == "disabled" {
				count = 2
			}
			if e != nil || calls != count || r.Quality.Execution != want {
				t.Fatal(mode, e, calls, r.Quality.Execution, string(JSON(r.Quality.ReviewRepair)))
			}
			if r.Quality.Calls[0].RawOutput != row.Report.Quality.Calls[0].RawOutput || r.Quality.Calls[1].RawOutput != row.Report.Quality.Calls[1].RawOutput {
				t.Fatal("original response changed")
			}
			if mode == "corrected" && (len(r.Findings) != 1 || r.Findings[0].Preconditions != good) {
				t.Fatal("exact new model field not retained")
			}
			if r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted {
				t.Fatal("approval widened")
			}
		})
	}
}
