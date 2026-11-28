package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestV217SourceSDKFullCallOutcomeAndScope(t *testing.T) {
	s, f := runtimeSnapshot214(t, true)
	s.sourceDependencies216 = true
	d := sourceSDKDependency216(s, f)
	if d == nil {
		t.Fatal("source dependency fixture")
	}
	for _, tc := range []struct {
		name, text       string
		positive, denied bool
	}{
		{"bare", "PutState返回nil错误。", true, false},
		{"qualified source call", `sdk.Instance.PutState("journal","record",value) 返回 nil 错误。`, true, false},
		{"bare source call", `PutState("journal","record",value) 成功。`, true, false},
		{"spaces", `sdk . Instance . PutState("journal", "record", value) error == nil。`, true, false},
		{"parentheses", `sdk.Instance.PutState(("journal"),"record",(value)) 返回nil错误。`, true, false},
		{"escaped equivalent key", `sdk.Instance.PutState("\x6aournal","record",value) 返回nil错误。`, true, false},
		{"denied complete call", `无需sdk.Instance.PutState("journal","record",value) 返回nil错误。`, false, true},
		{"double negative", `并非无需sdk.Instance.PutState("journal","record",value) 返回nil错误。`, true, false},
		{"uncertain", `可能sdk.Instance.PutState("journal","record",value) 成功。`, false, false},
		{"criticized", `“sdk.Instance.PutState("journal","record",value) 返回nil错误”缺乏证据。`, false, false},
		{"wrong qualifier", `other.Instance.PutState("journal","record",value) 返回nil错误。`, false, false},
		{"wrong key", `sdk.Instance.PutState("other","record",value) 返回nil错误。`, false, false},
		{"wrong value", `sdk.Instance.PutState("journal","record",raw) 返回nil错误。`, false, false},
		{"ellipsis", `sdk.Instance.PutState("journal","record",value...) 返回nil错误。`, false, false},
		{"quoted argument is not outcome", `fmt.Sprintf("PutState成功")`, false, false},
		{"outer outcome is not SDK outcome", `check(sdk.Instance.PutState("journal","record",value)) 返回nil错误。`, false, false},
		{"unclosed source call", `sdk.Instance.PutState("PutState成功"`, false, false},
		{"qualified bare denied", "无需sdk.Instance.PutState成功。", false, true},
		{"qualified bare wrong target", "other.Instance.PutState成功。", false, false},
		{"failed then success condition", `若PutState失败则拒绝；sdk.Instance.PutState("journal","record",value) 返回nil错误。`, true, false},
		{"embedded outcome in another SDK call", `sdk.Instance.PutStateByte("PutState成功","record",value) 返回nil错误。`, false, false},
		{"quoted argument cannot escape", `sdk.Instance.PutState("journal\") PutState成功","record",value) 返回nil错误。`, false, false},
		{"comment containing fake outcome", `fmt.Printf(/* PutState成功 */ "example")`, false, false},
		{"bare call convention", `sdk.Instance.PutState() 返回 nil 错误。`, true, false},
		{"outcome denial suffix", `sdk.Instance.PutState("journal","record",value) 返回nil错误不是必要条件。`, false, true},
		{"negative source outcome", `sdk.Instance.PutState("journal","record",value) 返回非nil错误。`, false, false},
		{"explicit assumption", `若sdk.Instance.PutState("journal","record",value) 返回nil错误。`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, n := sourceSDKSuccessSpecified217(tc.text, *d)
			if p != tc.positive || n != tc.denied {
				t.Fatalf("positive/denied %v/%v want%v/%v", p, n, tc.positive, tc.denied)
			}
		})
	}
}

func TestV217FullCallRecognitionUsesActualAliasAndValue(t *testing.T) {
	base, _ := runtimeSnapshot214(t, true)
	text := string(base.Manifest.Files[0].Data)
	text = strings.ReplaceAll(strings.Replace(text, `"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, 1), "sdk.", "ledger.")
	text = strings.ReplaceAll(text, "value", "payloadValue")
	s := flowSnapshot211(t, map[string]string{"main.go": text})
	s.sourceDependencies216 = true
	s.sourceFixes217 = true
	f := flowFinding211(t, s, "main.go", "func materialize", "CM-G02")
	d := sourceSDKDependency216(s, f)
	if d == nil || d.Policy != SourceDependencyPolicy217 {
		t.Fatal("new source dependency policy missing")
	}
	for _, tc := range []struct {
		text string
		want bool
	}{
		{`ledger.Instance.PutState("journal","record",payloadValue) 返回nil错误。`, true},
		{`sdk.Instance.PutState("journal","record",payloadValue) 返回nil错误。`, false},
		{`ledger.Instance.PutState("journal","record",value) 返回nil错误。`, false},
	} {
		p, n := sourceSDKSuccessSpecified216(tc.text, *d)
		if p != tc.want || n {
			t.Fatal("actual source binding ignored", tc.text, p, n)
		}
	}
	d.Policy = SourceDependencyPolicy216
	if p, _ := sourceSDKSuccessSpecified216(`ledger.Instance.PutState("journal","record",payloadValue) 返回nil错误。`, *d); p {
		t.Fatal("original216 behavior overwritten")
	}
}

func BenchmarkV217SourceSDKAssumptionRecognizer(b *testing.B) {
	d := SourceSDKDependency216{SDKMethod: "PutState", SDKAliases: []string{"sdk"}, WriteEvidence: Evidence{Quote: `sdk.Instance.PutState("journal","record",entry)`}}
	text := `环境读取值不同，sdk.Instance.PutState("journal","record",entry) 返回 nil 错误。`
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprint(enabled), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if enabled {
					sourceSDKSuccessSpecified217(text, d)
				} else {
					sourceSDKSuccessLegacy216(text, d)
				}
			}
		})
	}
}

func deleteSnapshot217(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	s := flowSnapshot211(t, map[string]string{"main.go": `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var history=map[string]string{}
func materialize(raw string)string{delete(history,"record");history["record"]=raw;return history["record"]}
` + caller211})
	s.sourceFixes217 = true
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	return s, flowFinding211(t, s, "main.go", `delete(history,"record")`, "CM-G03")
}
func TestV217DeleteProofVersionPinsAndAliasing(t *testing.T) {
	s, f := deleteSnapshot217(t)
	w := closedFlowFor211(s, f)
	if w == nil || w.Policy != ClosedFlowPolicy217 || w.Kind != "current_input_map_delete_overwrite" || w.SDKStatus != "REFERENCE_ONLY_UNDECLARED_SDK" || !strings.Contains(w.Scope, "sequential") || !strings.Contains(w.Scope, "concurrency") {
		t.Fatal("bounded versioned witness absent", w)
	}
	w.References[0].Quote = "changed"
	if closedFlowFor211(s, f) == nil {
		t.Fatal("mutable result poisoned source analysis")
	}
	s.sourceFixes217 = false
	if closedFlowFor211(s, f) != nil {
		t.Fatal("new proof accepted under old policy")
	}
	s.sourceFixes217 = true
	s.Manifest.Files[0].Data = append(append([]byte{}, s.Manifest.Files[0].Data...), '\n')
	if closedFlowFor211(s, f) != nil || len(buildClosedFlows211(s).Witnesses) != 0 {
		t.Fatal("stale source reused cached proof")
	}
}
func TestV217DefaultUnifiedDeleteProofRemovesModelReview(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			s, f := deleteSnapshot217(t)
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
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: "包级map影响业务。", Preconditions: "共享实例，PutState成功。", Suggestion: "直接使用raw，保留SDK错误检查。"}}
				} else {
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, ReviewDecision{ID: v["candidate_id"].(string), Disposition: "withdraw", Basis: "在顺序路径中先delete再由raw覆盖后读回，值等于当前raw，不依赖历史；不保证部署并发。"})
					}
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "delete-proof217", Mode: "audit", Model: qualityTestConfig(), LegacySourceFixesForEvaluation: legacy}, caller)
			want := 1
			if legacy {
				want = 2
			}
			if e != nil || calls != want || r.Quality.Execution != "COMPLETE" || len(r.Findings) != 0 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
				t.Fatal("default/legacy or approval boundary", e, calls, r.Quality.Execution)
			}
		})
	}
}
func TestV217FullCallCorrectionThroughUnifiedEntry(t *testing.T) {
	s, f := runtimeSnapshot214(t, true)
	dir := t.TempDir()
	for _, v := range s.Manifest.Files {
		if e := AtomicWrite(filepath.Join(dir, v.Path), v.Data); e != nil {
			t.Fatal(e)
		}
	}
	calls := 0
	good := `环境读取字符串不同，sdk.Instance.PutState("journal","record",value) 返回 nil 错误。`
	caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: "该值被写入链状态并作为成功响应返回。", Preconditions: "环境读取字符串不同。", Suggestion: "直接返回raw，保留SDK写入错误检查和失败拒绝。"}}
		} else {
			for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "环境值进入写入候选，补丁未执行。"}
				if strings.Contains(p, reviewRepairContract) {
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Preconditions: &good}
				}
				output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "source-call217", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 3 || r.Quality.Execution != "COMPLETE" || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 || len(r.Findings) != 1 || r.Findings[0].Preconditions != good || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("exact full-call correction failed", e, calls, r.Quality.Execution)
	}
}
func TestV217FourWorkerSourceQueriesDoNotMutateCache(t *testing.T) {
	s, f := deleteSnapshot217(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				w := closedFlowFor211(s, f)
				if w == nil {
					t.Error("proof lost")
					return
				}
				w.References[0].Quote = "mutated"
			}
		}()
	}
	wg.Wait()
	if closedFlowFor211(s, f) == nil {
		t.Fatal("cache poisoned")
	}
}

func TestV217DeleteOverwriteReadClosedShape(t *testing.T) {
	base := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var history=map[string]string{}
func materialize(raw string)string{delete(history,"record");history["record"]=raw;return history["record"]}
` + caller211
	for _, tc := range []struct {
		name, source, extra string
		known               bool
	}{
		{"canonical", base, "", true},
		{"renamed global", strings.ReplaceAll(base, "history", "archive"), "", true},
		{"escaped same key", strings.Replace(base, `delete(history,"record")`, `delete(history,"\x72ecord")`, 1), "", true},
		{"wrong deleted key", strings.Replace(base, `delete(history,"record")`, `delete(history,"other")`, 1), "", false},
		{"wrong read key", strings.Replace(base, `return history["record"]`, `return history["other"]`, 1), "", false},
		{"before-write historical read", strings.Replace(base, `delete(history,"record");history["record"]=raw;return history["record"]`, `previous:=history["record"];history["record"]=raw;return raw+previous`, 1), "", false},
		{"same-file builtin replacement", base + `func delete(m map[string]string,k string){}`, "", false},
		{"cross-file builtin replacement", base, `package p;func delete(m map[string]string,k string){}`, false},
		{"map escape", base + `func escape()map[string]string{return history}`, "", false},
		{"unchecked SDK", strings.Replace(base, "err!=nil", "err==nil", 1), "", false},
		{"exported map", strings.ReplaceAll(base, "history", "History"), "", false},
		{"wrong returned value", strings.Replace(base, `return history["record"]`, `return "fixed"`, 1), "", false},
		{"variadic delete", strings.Replace(base, `delete(history,"record")`, `delete(history,"record"...)`, 1), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"main.go": tc.source}
			if tc.extra != "" {
				files["extra.go"] = tc.extra
			}
			s := flowSnapshot211(t, files)
			x := indexFlows211(s)
			known := false
			if x != nil {
				for _, fn := range x.ordered {
					if fn.decl.Name.Name == "materialize" {
						_, _, e, refs, ok := globalMapDelete217(x, fn)
						known = ok
						if ok {
							if ValidateEvidence(s, e) != nil {
								t.Fatal("invalid write evidence")
							}
							for _, v := range refs {
								if ValidateEvidence(s, v) != nil {
									t.Fatal("invalid source reference")
								}
							}
						}
					}
				}
			}
			if known != tc.known {
				t.Fatalf("known%v want%v", known, tc.known)
			}
		})
	}
}
