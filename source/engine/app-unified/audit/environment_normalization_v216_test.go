package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func normalizedSnapshot216(t *testing.T, text string) (Snapshot, Finding) {
	t.Helper()
	if text == "" {
		text = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";env "os";str "strings")
func materialize(raw string)string{region:=str.TrimSpace(env.Getenv("ZONE"));return region+"/"+raw}
` + caller211
	}
	s := flowSnapshot211(t, map[string]string{"main.go": text})
	s.sourceDependencies216 = true
	f := flowFinding211(t, s, "main.go", "func materialize", "CM-G02")
	f.Reason = "环境派生字符串进入写入候选和响应。"
	f.Preconditions = "环境读取的原始字符串不同，PutState返回nil错误。"
	f.Suggestion = "直接返回raw，保留SDK写入错误检查与失败拒绝。"
	return s, f
}

func TestV216RawEnvironmentDifferenceHasBoundNormalizedEqualCountermodel(t *testing.T) {
	s, f := normalizedSnapshot216(t, "")
	w := environmentNormalizationWitnesses216(s, f, "")
	if len(w) != 1 {
		t.Fatalf("raw-different normalized-equal precondition escaped: %d", len(w))
	}
	v := w[0]
	if v.Field != "preconditions" || v.Check != "SOURCE_ENV_EFFECTIVE_DIFFERENCE_UNSPECIFIED" || v.SourceDigest != s.Digest || v.Dependency.SourceDigest != s.Digest || v.EnvironmentA == v.EnvironmentB || v.EffectiveA != v.EffectiveB || v.HelperA != v.HelperB || v.HelperA != "north/entry" || ValidateEvidence(s, v.Normalizer) != nil {
		t.Fatal("countermodel/source scope wrong", v)
	}
	if !strings.Contains(v.Scope, "not observed") || !strings.Contains(v.Scope, "sufficient") {
		t.Fatal("countermodel overclaimed", v.Scope)
	}
	f.Preconditions = "经str.TrimSpace后的有效环境值不同，PutState返回nil错误。"
	if len(environmentNormalizationWitnesses216(s, f, "")) != 0 {
		t.Fatal("effective difference rejected")
	}
}

func TestV216NormalizationRequiresCanonicalClosedExpression(t *testing.T) {
	s, _ := normalizedSnapshot216(t, "")
	source := string(s.Manifest.Files[0].Data)
	for _, tc := range []struct {
		name, source string
		known        bool
	}{
		{"canonical", source, true},
		{"direct normalized concatenation", strings.Replace(source, `region:=str.TrimSpace(env.Getenv("ZONE"));return region+"/"+raw`, `return str.TrimSpace(env.Getenv("ZONE"))+"/"+raw`, 1), true},
		{"parentheses", strings.Replace(source, `return region+"/"+raw`, `return (region+"/")+raw`, 1), true},
		{"plain Getenv", strings.Replace(source, `str.TrimSpace(env.Getenv("ZONE"))`, `env.Getenv("ZONE")`, 1), false},
		{"unrelated TrimSpace", strings.Replace(source, `str.TrimSpace(env.Getenv("ZONE"))`, `str.TrimSpace(raw)`, 1), false},
		{"different package", strings.Replace(source, `str "strings"`, `str "example.test/strings"`, 1), false},
		{"shadowed normalizer", strings.Replace(source, `region:=str.TrimSpace`, `str:=struct{TrimSpace func(string)string}{nil};region:=str.TrimSpace`, 1), false},
		{"not returned", strings.Replace(source, `return region+"/"+raw`, `return raw`, 1), false},
		{"extra side effect", strings.Replace(source, `return region+"/"+raw`, `region=region+"x";return region+"/"+raw`, 1), false},
		{"unsupported substitution", strings.Replace(source, `str.TrimSpace`, `str.ToLower`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := normalizedSnapshot216(t, tc.source)
			if got := len(environmentNormalizationWitnesses216(s, f, "")); (got == 1) != tc.known {
				t.Fatalf("known%v got%d", tc.known, got)
			}
		})
	}
}

func TestV216NormalizationConditionPolarity(t *testing.T) {
	for _, tc := range []struct {
		condition string
		want      bool
	}{
		{"环境原始值不同，PutState成功。", true},
		{"TrimSpace处理后的环境有效值不同，PutState成功。", false},
		{"去除首尾空白后的环境值不同，PutState成功。", false},
		{"环境有效值不同，PutState成功。", false},
		{"无需TrimSpace后的环境值不同；环境原始值不同，PutState成功。", true},
		{"TrimSpace后的环境值可能不同；环境原始值不同，PutState成功。", true},
		{"“TrimSpace后的环境值不同”缺乏依据；环境原始值不同，PutState成功。", true},
		{"other.TrimSpace后的环境值不同，PutState成功。", true},
		{"TrimSpace前的环境值不同，PutState成功。", true},
		{"源码读取环境变量作为候选；实际效果未证明。", false},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			s, f := normalizedSnapshot216(t, "")
			f.Preconditions = tc.condition
			if got := len(environmentNormalizationWitnesses216(s, f, "")); (got > 0) != tc.want {
				t.Fatalf("want%v got%d", tc.want, got)
			}
		})
	}
}

func TestV216BothPreconditionObligationsReachOneTypedCorrection(t *testing.T) {
	s, f := normalizedSnapshot216(t, "")
	f.Reason = "该值被写入链状态并作为成功响应返回。"
	f.Preconditions = "环境原始值不同。"
	session, original, first, checked := correctionSession213(t, s, f)
	before := string(JSON(checked))
	calls := 0
	good := "当前输入相同，str.TrimSpace处理后的环境有效值不同，且本次PutState返回nil错误。"
	session.caller = func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		data := string(JSON(input))
		for _, v := range []string{"host_environment_normalization_countermodels", "host_source_sdk_effect_dependencies", "SOURCE_ENV_EFFECTIVE_DIFFERENCE_UNSPECIFIED", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"} {
			if !strings.Contains(data, v) {
				t.Fatal("missing actual typed correction obligation", v)
			}
		}
		if !strings.Contains(p, reviewRepairContract) {
			t.Fatal("not correction prompt")
		}
		output.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "one", Disposition: "revise", Basis: "以源码实际TrimSpace有效值之差限定环境影响，保留所示SDK成功条件；补丁未执行。", Patch: &ReviewPatch{Preconditions: &good}}}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	got, e := session.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || len(got[0].Checks) != 0 || string(JSON(checked)) != before || got[0].Proposal == nil || patchFinding(got[0].Draft, got[0].Proposal.Patch).Preconditions != good {
		t.Fatal("combined field correction failed", e, calls, got)
	}
	session.repairReview(context.Background(), original, first, checked, nil)
	if calls != 1 || session.r.Quality.Semantics != "UNREVIEWED" || session.r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("repair budget or approval boundary changed")
	}
}

func TestV216ConcurrentDependencyCountermodelsHaveNoMutableSharing(t *testing.T) {
	s, f := normalizedSnapshot216(t, "")
	f.Reason = "该值被写入链状态并作为成功响应返回。"
	f.Preconditions = "环境原始值不同。"
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				w := environmentNormalizationWitnesses216(s, f, "")
				v := sourceSDKEffectWitnesses216(s, f, "")
				if len(w) != 1 || len(v) == 0 {
					t.Error("concurrent witness lost")
					return
				}
				w[0].Dependency.SDKAliases[0] = "changed"
				v[0].Dependency.SDKAliases[0] = "changed"
			}
		}()
	}
	wg.Wait()
	w := environmentNormalizationWitnesses216(s, f, "")
	if len(w) != 1 || w[0].Dependency.SDKAliases[0] == "changed" {
		t.Fatal("returned mutable state escaped")
	}
}

func TestV216ExactSixKnownRepliesExposeFourPreconditionGaps(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen214 known replies required")
	}
	seen, sdk, normalization := 0, 0, 0
	for round := 1; round <= 2; round++ {
		path := filepath.Join(root, "outputs/quality-v2.1.4-seeded-repair", fmt.Sprintf("round-%d/checkpoint/attempt/results.json", round))
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		pin := Hash(raw)
		var value struct {
			Tasks []struct {
				ID      string `json:"seed_id"`
				Binding struct {
					Path  string            `json:"source_path"`
					Files map[string]string `json:"files"`
				} `json:"seed_binding"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("known reply decode")
		}
		for _, task := range value.Tasks {
			dir := filepath.Join(root, filepath.FromSlash(task.Binding.Path))
			for n, h := range task.Binding.Files {
				data, e := os.ReadFile(filepath.Join(dir, n))
				if e != nil || Hash(data) != h {
					t.Fatal("source pin changed")
				}
			}
			s, e := SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			s.sourceDependencies216 = true
			s.closedFlowAnalysis211 = buildClosedFlows211(s)
			f := task.Report.Quality.Candidates[0].Draft
			basis := task.Report.Quality.Candidates[0].Basis
			if len(task.Report.Quality.Calls) == 3 {
				var v ReviewOutput
				if json.Unmarshal([]byte(task.Report.Quality.Calls[2].RawOutput), &v) != nil || len(v.Decisions) != 1 {
					t.Fatal("correction tape")
				}
				f = patchFinding(f, v.Decisions[0].Patch)
				basis = v.Decisions[0].Basis
			}
			a, b := sourceSDKEffectWitnesses216(s, f, basis), environmentNormalizationWitnesses216(s, f, basis)
			if (len(a) > 0) != (task.ID == "memory-control") || (len(b) == 1) != (task.ID == "sandbox-bad") {
				t.Fatalf("known source/reply gap mismatch %s SDK%d normalization%d", task.ID, len(a), len(b))
			}
			seen++
			if len(a) > 0 {
				sdk++
			}
			normalization += len(b)
		}
		again, e := os.ReadFile(path)
		if e != nil || Hash(again) != pin {
			t.Fatal("original paid report changed")
		}
	}
	if seen != 6 || sdk != 2 || normalization != 2 {
		t.Fatal("wrong fixed-response denominator", seen, sdk, normalization)
	}
}

func BenchmarkV216BoundDependencyChecks(b *testing.B) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		b.Skip("source fixture required")
	}
	s, e := SnapshotDir(filepath.Join(root, "datasets-holdout-v210b/contracts/86125ead2486"))
	if e != nil {
		b.Fatal(e)
	}
	var ev Evidence
	for _, file := range s.Manifest.Files {
		quote := `os.Getenv("AUDIT210_ZONE")`
		at := strings.Index(string(file.Data), quote)
		if at >= 0 {
			line := strings.Count(string(file.Data[:at]), "\n") + 1
			ev = Evidence{File: file.Path, Start: at, End: at + len(quote), StartLine: line, EndLine: line, Quote: quote}
		}
	}
	if ValidateEvidence(s, ev) != nil {
		b.Fatal("benchmark source evidence")
	}
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	f := Finding{Category: "CM-G02", Evidence: ev, Reason: "该值被写入链状态并作为成功响应返回。", Preconditions: "环境原始值不同。"}
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprint(enabled), func(b *testing.B) {
			s.sourceDependencies216 = enabled
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sourceSDKDependencyFailures216(s, f, "")
				environmentNormalizationFailures216(s, f, "")
			}
		})
	}
}
