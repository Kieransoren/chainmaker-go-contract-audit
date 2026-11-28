package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const callbackDiscardR03 = `func Core(parts []string,put func(string,string)error)error{for i,item:=range parts{_ = put(strconv.Itoa(i),item)};return nil}`
const callbackForwardR03 = `func Core(parts []string,put func(string,string)error)error{for i,item:=range parts{if err:=put(strconv.Itoa(i),item);err!=nil{return err}};return nil}`
const callbackSDKCallerR03 = `func caller(parts []string)error{return Core(parts,func(k,v string)error{return sdk.Instance.PutState("parts",k,v)})}`
const callbackSDKImportsR03 = `package p
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
`

func callbackFindingR03(t *testing.T, source, function string) (Snapshot, Finding) {
	t.Helper()
	_, s := qualityFixture(t, source)
	s = currentSnapshot207(t, s)
	x := indexFlows211(s)
	if x == nil || len(x.functions[function]) != 1 {
		t.Fatal("invalid source fixture")
	}
	fn := x.functions[function][0]
	f := Finding{ID: "callback-finding", Category: "CM-G04", Evidence: fn.unit.evidence(fn.decl),
		Reason:        "Core 在逐项循环中丢弃状态写入回调返回的错误，正常循环结束后返回 nil。",
		Preconditions: "回调和循环正常返回，某次状态写入回调返回非 nil 错误；未证明写入是否应用或链上提交。",
		Suggestion:    "在循环内逐次检查回调的 error 并立即向上传播；保留全部分片、键值和 SDK 错误处理，未验证补丁。"}
	return s, f
}

func TestDeliveryR03CallbackOperationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, core, caller, function string
		bound                        bool
	}{
		{"PutState", callbackDiscardR03, callbackSDKCallerR03, "Core", true},
		{"PutStateFromKey", callbackDiscardR03, strings.ReplaceAll(callbackSDKCallerR03, `PutState("parts",k,v)`, `PutStateFromKey(k,v)`), "Core", true},
		{"renamed", strings.NewReplacer("Core", "WriteAll", "put", "saveFn", "parts", "entries").Replace(callbackDiscardR03), strings.ReplaceAll(callbackSDKCallerR03, "Core", "WriteAll"), "WriteAll", true},
		{"propagated error", callbackForwardR03, callbackSDKCallerR03, "Core", false},
		{"forwarded callback", callbackDiscardR03, `func wrap(k,v string)error{return sdk.Instance.PutState("parts",k,v)};func caller(parts []string)error{return Core(parts,func(k,v string)error{return wrap(k,v)})}`, "Core", false},
		{"function alias", callbackDiscardR03, `func caller(parts []string)error{invoke:=Core;return invoke(parts,func(k,v string)error{return sdk.Instance.PutState("parts",k,v)})}`, "Core", false},
		{"multiple sites", callbackDiscardR03, `func caller(parts []string)error{Core(parts,func(k,v string)error{return sdk.Instance.PutState("a",k,v)});return Core(parts,func(k,v string)error{return sdk.Instance.PutState("b",k,v)})}`, "Core", false},
		{"changed callback value", callbackDiscardR03, strings.ReplaceAll(callbackSDKCallerR03, `"parts",k,v`, `"parts",k,"changed"`), "Core", false},
		{"unknown SDK method", callbackDiscardR03, strings.ReplaceAll(callbackSDKCallerR03, "PutState(", "PutStateUnknown("), "Core", false},
		{"dynamic namespace", callbackDiscardR03, strings.ReplaceAll(callbackSDKCallerR03, `"parts",k,v`, `namespace,k,v`), "Core", false},
		{"extra callback statements", callbackDiscardR03, strings.ReplaceAll(callbackSDKCallerR03, `return sdk.Instance`, `k="changed";return sdk.Instance`), "Core", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := callbackFindingR03(t, callbackSDKImportsR03+tc.core+"\n"+tc.caller, tc.function)
			checks := candidateChecks(s, f, sdkReference(s))
			mismatch := strings.Contains(strings.Join(checks, ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH")
			if mismatch == tc.bound {
				t.Fatalf("bound=%t checks=%v", tc.bound, checks)
			}
		})
	}
}

func TestDeliveryR03BodylessFunctionRemainsUnknown(t *testing.T) {
	defer func() {
		if v := recover(); v != nil {
			t.Errorf("bodyless source panicked instead of remaining unsupported: %v", v)
		}
	}()
	dir, s := qualityFixture(t, callbackSDKImportsR03+`func Core(parts []string,put func(string,string)error)error`+"\n"+callbackSDKCallerR03)
	if indexFlows211(s) != nil {
		t.Fatal("bodyless function received a closed flow index")
	}
	caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		if prompt == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{}
		} else {
			for _, c := range in.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, ReviewDecision{ID: c["candidate_id"].(string), Disposition: "unresolved", Basis: "无函数体的调用路径未验证。"})
			}
		}
		return Usage{Requests: 1}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "bodyless-source", Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
	if e != nil {
		t.Fatal(e)
	}
	if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("unsupported source upgraded approval")
	}
	// The public workflow already blocks such inputs before building flow tools.
	// Keep that existing PARTIAL diagnostic, as well as hardening direct indexing.
	found := false
	for _, d := range r.Diagnostics {
		found = found || d.Code == "SOURCE_IMPLEMENTATION_UNAVAILABLE"
	}
	if r.AnalysisStatus != "PARTIAL" || !found || r.Quality.ClosedFlows211 != nil {
		t.Fatal("bodyless input bypassed its existing source-implementation gate", r.AnalysisStatus, r.Diagnostics)
	}
}

func TestDeliveryR03SourceAndSDKPins(t *testing.T) {
	for _, kind := range []string{"stale digest", "stale bytes", "SDK replacement"} {
		t.Run(kind, func(t *testing.T) {
			s, f := callbackFindingR03(t, callbackSDKImportsR03+callbackDiscardR03+"\n"+callbackSDKCallerR03, "Core")
			switch kind {
			case "stale digest":
				s.Digest = "stale"
			case "stale bytes":
				s.Manifest.Files[0].Data = append(append([]byte(nil), s.Manifest.Files[0].Data...), byte(' '))
			case "SDK replacement":
				dir, _ := qualityFixture(t, callbackSDKImportsR03+callbackDiscardR03+"\n"+callbackSDKCallerR03)
				if e := os.WriteFile(dir+"/go.mod", []byte("module p\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./other\n"), 0600); e != nil {
					t.Fatal(e)
				}
				var e error
				s, e = SnapshotDir(dir)
				if e != nil {
					t.Fatal(e)
				}
				s = currentSnapshot207(t, s)
			}
			checks := candidateChecks(s, f, sdkReference(s))
			if !strings.Contains(strings.Join(checks, ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH") {
				t.Fatal("unbound source/SDK gained callback authority", checks)
			}
		})
	}
}

func TestDeliveryR03BindingDoesNotApproveNoApplicationClaims(t *testing.T) {
	s, f := callbackFindingR03(t, callbackSDKImportsR03+callbackDiscardR03+"\n"+callbackSDKCallerR03, "Core")
	f.Reason += "PutState 返回非 nil 错误并没有写入。"
	c := CandidateRecord{ID: "candidate-0001", Original: f, Draft: f}
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{{ID: c.ID, Disposition: "accept", Basis: "PutState 返回非 nil 错误并没有写入。"}}}, sdkReference(s))
	if e != nil || len(out) != 1 {
		t.Fatal(e)
	}
	if !strings.Contains(strings.Join(out[0].Checks, ","), "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN") {
		t.Fatal("unsupported SDK effect escaped", out[0].Checks)
	}
}

func TestDeliveryR03FreshBindingOverridesPersistedMetadata(t *testing.T) {
	s, f := callbackFindingR03(t, callbackSDKImportsR03+callbackDiscardR03+"\n"+callbackSDKCallerR03, "Core")
	c := CandidateRecord{ID: "candidate-0001", Original: f, Draft: f}
	var poisoned map[string]interface{}
	json.Unmarshal(JSON(c), &poisoned)
	poisoned["host_callback_sdk_binding_r03"] = map[string]interface{}{"source_digest": "old", "sdk_method": "PutStateUnknown"}
	json.Unmarshal(JSON(poisoned), &c)
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{{ID: c.ID, Disposition: "accept", Basis: "仅核对源码错误传播，SDK效果与补丁未验证。"}}}, sdkReference(s))
	if e != nil || len(out) != 1 {
		t.Fatal(e)
	}
	var saved map[string]interface{}
	json.Unmarshal(JSON(out[0]), &saved)
	w, ok := saved["host_callback_sdk_binding_r03"].(map[string]interface{})
	if !ok || w["source_digest"] != s.Digest || w["sdk_method"] != "PutState" || w["actor"] != "HOST_CALLBACK_SDK_BINDER" {
		t.Fatal("stale/absent HOST proof", saved["host_callback_sdk_binding_r03"])
	}
}

func TestDeliveryR03FourWorkerIsolation(t *testing.T) {
	for worker := 0; worker < 4; worker++ {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			s, f := callbackFindingR03(t, callbackSDKImportsR03+callbackDiscardR03+"\n"+callbackSDKCallerR03, "Core")
			for i := 0; i < 8; i++ {
				checks := candidateChecks(s, f, sdkReference(s))
				if strings.Contains(strings.Join(checks, ","), "CATEGORY_EVIDENCE_OPERATION_MISMATCH") {
					t.Fatal("binding lost under concurrent audits")
				}
			}
		})
	}
}

func TestDeliveryR03Recorded16(t *testing.T) {
	raw, e := os.ReadFile(archivedFixturePath(t, "AUDIT_DELIVERY_R02_FIXTURE"))
	if e != nil {
		t.Fatal(e)
	}
	var rows []capturedRejectedList223
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 16 {
		t.Fatal("all16 required")
	}
	results := []map[string]interface{}{}
	for _, row := range rows {
		t.Run(row.CaseID, func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, out interface{}) (Usage, error) {
				calls++
				var value interface{} = row.Review
				if prompt == discoveryContract {
					value = row.Discovery
				}
				if calls > 2 {
					t.Fatal("unexpected extra callback")
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(value), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), LegacyReplayHelpersForEvaluation: true, LegacyFunctionContractsForEvaluation: true}, caller)
			if e != nil {
				t.Fatal(e)
			}
			if r.SourceDigest != row.SourceDigest || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("source/execution/approval widened")
			}
			cats := []string{}
			for _, f := range r.Findings {
				cats = append(cats, f.Category)
			}
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "scripted_callbacks": calls, "execution": r.Quality.Execution, "categories": cats, "report": r})
		})
	}
	if path := os.Getenv("AUDIT_DELIVERY_R03_REPLAY"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(map[string]interface{}{"scope": "16 captured responses replayed locally; no new inference", "new_provider_requests": 0, "results": results}); e != nil {
			t.Fatal(e)
		}
	}
}
