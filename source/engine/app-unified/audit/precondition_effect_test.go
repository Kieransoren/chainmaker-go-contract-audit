package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func preconditionEffectFixture(t *testing.T) (Snapshot, Report) {
	t.Helper()
	root := filepath.Join("testdata", "precondition-effect")
	raw, err := os.ReadFile(filepath.Join(root, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err = json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	session := &unifiedSession{q: Request{Path: filepath.Join(root, "source")}, r: Report{Quality: &QualityReport{}}}
	if err = snapshotStage(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if session.source.Digest != r.SourceDigest || len(r.Findings) != 1 {
		t.Fatal("source/report binding")
	}
	if !session.source.sourceDependencies216 || !session.source.sdkPaths222 {
		t.Fatal("production flags missing")
	}
	return session.source, r
}
func effectObservation(t *testing.T, name string, s Snapshot, f Finding, basis string, want string) {
	t.Helper()
	d := sourceSDKDependency216(s, f)
	witnesses := sourceSDKEffectWitnesses216(s, f, basis)
	checks := sourceSDKDependencyFailures216(s, f, basis)
	got := ""
	if len(checks) > 0 {
		got = checks[0].Check
	}
	out := map[string]interface{}{"case": name, "dependency_bound": d != nil, "dependency": d, "expected_check": want, "observed_check": got, "witnesses": witnesses, "field_failures": checks, "model_requests": 0, "source_executed": false}
	if err := os.WriteFile(filepath.Join(t.TempDir(), name+".json"), JSON(out), 0600); err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("exact source dependency not bound; field-only hypothesis insufficient")
	}
	for _, w := range witnesses {
		fields := map[string]string{"reason": f.Reason, "basis": basis, "preconditions": f.Preconditions}
		text, ok := fields[w.Field]
		if !ok || w.Start < 0 || w.End > len(text) || w.Start >= w.End || text[w.Start:w.End] != w.Quote || w.SourceDigest != s.Digest {
			t.Fatal("witness not bound to actual field/source")
		}
	}
	if got != want {
		t.Fatalf("%s want=%q got=%q", name, want, got)
	}
}
func TestPreconditionEffectFrozenReport(t *testing.T) {
	s, r := preconditionEffectFixture(t)
	basis := ""
	if len(r.Quality.Candidates) > 0 {
		basis = r.Quality.Candidates[0].Basis
	}
	effectObservation(t, "frozen-report", s, r.Findings[0], basis, "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED")
}
func TestPreconditionEffectFieldPolarity(t *testing.T) {
	s, r := preconditionEffectFixture(t)
	const missing = "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"
	const denied = "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED"
	for _, tc := range []struct{ name, reason, condition, basis, want string }{
		{"preconditions-only", "源码构造字符串候选。", "该值被写入链状态并作为成功响应返回。", "", missing},
		{"preconditions-original", "源码构造字符串候选。", r.Findings[0].Preconditions, "", missing},
		{"nil-normal-qualified", "源码构造字符串候选。", "各调用正常返回，chain.Instance.PutState返回nil错误；该值被写入链状态并作为成功响应返回。", "", ""},
		{"nil-denied", "源码构造字符串候选。", "无需PutState返回nil错误；该值被写入链状态并作为成功响应返回。", "", denied},
		{"uncertain-nil", "源码构造字符串候选。", "PutState可能成功；该值被写入链状态并作为成功响应返回。", "", missing},
		{"wrong-sdk-qualifier", "源码构造字符串候选。", "other.Instance.PutState返回nil错误；该值被写入链状态并作为成功响应返回。", "", missing},
		{"negated-effect", "源码构造字符串候选。", "该值未被写入链状态并作为成功响应返回。", "", ""},
		{"uncertain-effect", "源码构造字符串候选。", "该值可能被写入链状态并作为成功响应返回。", "", ""},
		{"quoted-criticism", "源码构造字符串候选。", "原文“该值被写入链状态并作为成功响应返回”缺乏源码证据。", "", ""},
		{"attempt-only", "源码构造字符串候选。", "只说明拟传给PutState的候选值；未证明本次SDK结果或真实链应用。", "", ""},
		{"error-branch", "源码构造字符串候选。", "PutState返回非nil时进入Error分支，不会到Success。", "", ""},
		{"reason-existing", "该值被写入链状态并作为成功响应返回。", "调用发生。", "", missing},
		{"basis-existing", "源码构造字符串候选。", "调用发生。", "该值被写入链状态并作为成功响应返回。", missing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := r.Findings[0]
			f.Reason = tc.reason
			f.Preconditions = tc.condition
			effectObservation(t, tc.name, s, f, tc.basis, tc.want)
		})
	}
}

func TestPreconditionEffectUnifiedEntryPreservesUnresolved(t *testing.T) {
	_, original := preconditionEffectFixture(t)
	f := original.Findings[0]
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
		} else {
			for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "只保留当前源码候选，补丁未验证。"})
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	store := Store{Root: t.TempDir()}
	r, err := runUnified(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: "precondition effect integration", Mode: "audit", Model: qualityTestConfig()}, caller)
	if err != nil {
		t.Fatal(err)
	}
	code := "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"
	found := false
	for _, c := range r.Quality.Candidates {
		for _, check := range append(append([]string{}, c.Checks...), c.InitialChecks...) {
			found = found || check == code
		}
	}
	if !found || r.Quality.Execution != "PARTIAL" || r.Gate != "REVIEW_REQUIRED" || calls < 2 || calls > 4 {
		t.Fatalf("gate missing: calls=%d execution=%s gate=%s quality=%s", calls, r.Quality.Execution, r.Gate, JSON(r.Quality))
	}
	loaded, _, err := store.Load(r.ID)
	if err != nil || loaded.Quality.SourceExecuted || loaded.Quality.Semantics != "UNREVIEWED" || loaded.Quality.FixVerification != "NOT_TESTED" || !strings.Contains(string(JSON(loaded.Quality)), code) {
		t.Fatal("reload or semantic boundaries lost", err)
	}
	t.Logf("unified entry: stub_calls=%d provider_requests=0 gate=%s execution=%s", calls, r.Gate, r.Quality.Execution)
}
