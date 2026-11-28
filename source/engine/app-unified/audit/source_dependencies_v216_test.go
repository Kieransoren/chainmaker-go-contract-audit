package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestV216NonNumericEffectsRequireCheckedSDKSuccess(t *testing.T) {
	for _, env := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "environment"}[env], func(t *testing.T) {
			s, f := runtimeSnapshot214(t, env)
			s.sourceDependencies216 = true
			f.Reason = "该值被写入链状态并作为成功响应返回。"
			f.Preconditions = "该函数被调用，输入与既有历史值不同。"
			f.Suggestion = "仅基于当前输入，保留SDK错误检查。"
			found := false
			for _, x := range reviewBoundFieldFailures(s, f, "") {
				found = found || x.Field == "preconditions" && x.Check == "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"
			}
			if !found {
				t.Fatal("nonnumeric SDK-success prerequisite escaped")
			}
		})
	}
}

func TestV216SDKDependencyIsConditionalAndSourceBound(t *testing.T) {
	base, _ := runtimeSnapshot214(t, true)
	source := string(base.Manifest.Files[0].Data)
	for _, tc := range []struct {
		name, text, module string
		known              bool
	}{
		{"canonical undeclared", source, "", true},
		{"canonical declared", source, "module example.test/p\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", true},
		{"SDK alias", strings.ReplaceAll(source, "sdk", "ledger"), "", false},
		{"canonical renamed alias", strings.ReplaceAll(strings.Replace(source, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, 1), "sdk.", "ledger."), "", true},
		{"SDK replacement", source, "module example.test/p\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./local\n", false},
		{"unavailable version", source, "module example.test/p\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.4.0\n", false},
		{"no checked error", strings.Replace(source, "err!=nil", "err==nil", 1), "", false},
		{"two supported callers", source + strings.Replace(caller211, "func commit(", "func second(", 1), "", false},
		{"wrong Success payload", strings.Replace(source, "[]byte(value)", "[]byte(raw)", 1), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"main.go": tc.text}
			if tc.module != "" {
				files["go.mod"] = tc.module
			}
			s := flowSnapshot211(t, files)
			s.sourceDependencies216 = true
			f := flowFinding211(t, s, "main.go", "func materialize", "CM-G02")
			d := sourceSDKDependency216(s, f)
			if (d != nil) != tc.known {
				t.Fatalf("known=%v dependency=%+v", tc.known, d)
			}
			if d == nil {
				return
			}
			if d.ID == "" || d.SourceDigest != s.Digest || d.SDKStatus != sdkReference(s).Status || !strings.Contains(d.Scope, "Reference-only undeclared SDK remains reference-only") {
				t.Fatal("binding/scope lost", d)
			}
			for _, e := range []Evidence{d.HelperEvidence, d.CallerEvidence, d.WriteEvidence, d.ErrorGuard, d.Success} {
				if ValidateEvidence(s, e) != nil {
					t.Fatal("invalid source evidence")
				}
			}
			for i := range s.Manifest.Files {
				if strings.HasSuffix(s.Manifest.Files[i].Path, ".go") {
					s.Manifest.Files[i].Data = append(append([]byte{}, s.Manifest.Files[i].Data...), '\n')
					break
				}
			}
			if sourceSDKDependency216(s, f) != nil {
				t.Fatal("tampered source reused dependency")
			}
		})
	}
}

func TestV216SDKAssumptionPolarityAndEffectScope(t *testing.T) {
	for _, tc := range []struct{ name, condition, reason, code string }{
		{"missing", "输入不同。", "该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
		{"denied", "无需PutState返回nil错误。", "该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED"},
		{"uncertain", "PutState可能成功。", "该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
		{"wrong qualifier", "other.Instance.PutState返回nil错误。", "该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
		{"qualified", "sdk.Instance.PutState返回nil错误。", "该值被写入链状态并作为成功响应返回。", ""},
		{"nil error", "PutState的error==nil。", "该值被写入链状态并作为成功响应返回。", ""},
		{"criticized outcome not assumption", "“PutState成功”缺乏证据。", "该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
		{"conditional source guard", "执行到该函数。", "源码先检查PutState错误，非nil返回Error，只有nil才到Success。", ""},
		{"negated actual effect", "输入不同。", "该值未被写入链状态。", ""},
		{"criticized actual effect", "输入不同。", "原文“该值被写入链状态并作为成功响应返回”缺乏源码证据。", ""},
		{"uncertain actual effect", "输入不同。", "该值可能被写入链状态并作为成功响应返回。", ""},
		{"mixed criticism and assertion", "输入不同。", "原文“该值被写入链状态”缺乏源码证据；该值被写入链状态并作为成功响应返回。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			s.sourceDependencies216 = true
			f.Preconditions = tc.condition
			f.Reason = tc.reason
			w := sourceSDKEffectWitnesses216(s, f, "")
			if tc.code == "" && len(w) != 0 || tc.code != "" && (len(w) == 0 || w[0].Check != tc.code) {
				t.Fatalf("want %s got %+v", tc.code, w)
			}
			for _, v := range w {
				if v.Quote != f.Reason[v.Start:v.End] || v.Dependency.SourceDigest != s.Digest {
					t.Fatal("witness not bound")
				}
			}
		})
	}
}

func TestV216SDKRepairUsesActualMissingFieldAndOneCorrection(t *testing.T) {
	s, f := runtimeSnapshot214(t, true)
	s.sourceDependencies216 = true
	f.Reason = "该环境字符串被写入链状态并作为成功响应返回。"
	f.Preconditions = "环境读取的字符串不同。"
	f.Suggestion = "直接返回raw，保留SDK写入错误检查和失败拒绝。"
	session, original, first, checked := correctionSession213(t, s, f)
	before := string(JSON(checked))
	calls := 0
	good := "环境读取的字符串不同，本次PutState返回nil错误。"
	session.caller = func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		text := string(JSON(input))
		if !strings.Contains(p, reviewRepairContract) || !strings.Contains(text, "host_source_sdk_effect_dependencies") || !strings.Contains(text, "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED") {
			t.Fatal("typed actual dependency absent from correction")
		}
		output.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "one", Disposition: "revise", Basis: "该值被写入链状态并作为成功响应返回，限于所补充的SDK成功条件；不声称部署提交。", Patch: &ReviewPatch{Preconditions: &good}}}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	got, e := session.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || len(got) != 1 || got[0].Disposition == "unresolved" || len(got[0].Checks) != 0 || patchFinding(got[0].Draft, got[0].Proposal.Patch).Preconditions != good || string(JSON(checked)) != before {
		t.Fatal("one-correction or immutable original boundary failed", e, calls, got)
	}
	if session.r.Quality.Semantics != "UNREVIEWED" || session.r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("correction promoted semantic/patch approval")
	}
}

func TestV216UnifiedEntryEnablesDependencyAndPrivate215PreservesOld(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			dir := t.TempDir()
			for _, v := range s.Manifest.Files {
				if e := AtomicWrite(filepath.Join(dir, v.Path), v.Data); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				calls++
				if p == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: "该环境字符串被写入链状态并作为成功响应返回。", Preconditions: "环境字符串不同。", Suggestion: "直接返回raw，保留SDK写入错误检查和失败拒绝。"}}
				} else {
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "保留该环境值的源码路径，补丁尚未执行。"})
					}
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "sdk-dependency216", Mode: "audit", Model: qualityTestConfig(), LegacySourceDependenciesForEvaluation: legacy}, caller)
			want, wantCalls := "PARTIAL", 3
			if legacy {
				want, wantCalls = "COMPLETE", 2
			}
			if e != nil || r.Quality.Execution != want || calls != wantCalls || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("default gate or original215 replay failed", e, r.Quality.Execution, calls)
			}
		})
	}
}
func TestV216ExplicitSDKSuccessAndSourceOnlyClaimsRemainSeparate(t *testing.T) {
	for _, tc := range []struct{ name, reason, condition string }{
		{"explicit nil", "该值被写入链状态并作为成功响应返回。", "环境值不同，PutState返回nil错误。"},
		{"explicit success", "该值被写入链状态并作为成功响应返回。", "先前值不同，SDK写入成功。"},
		{"source write candidate", "该值进入PutState写入候选；SDK效果和响应尚未证明。", "该函数被调用。"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			s.sourceDependencies216 = true
			f.Reason = tc.reason
			f.Preconditions = tc.condition
			for _, x := range reviewBoundFieldFailures(s, f, "") {
				if strings.HasPrefix(x.Check, "SOURCE_EFFECT_SDK_SUCCESS_") {
					t.Fatal("conditional/source-only text falsely rejected", x)
				}
			}
		})
	}
}
