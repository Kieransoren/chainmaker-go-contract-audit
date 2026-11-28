package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func contractCaseR05(t *testing.T, id string) (Snapshot, CandidateRecord, ReviewDecision) {
	t.Helper()
	row := replayRowR04(t, id)
	_, s := replayFixtureR04(t, id, nil)
	if row.Report.Quality == nil || len(row.Report.Quality.Candidates) != 1 || len(row.Review.Decisions) != 1 {
		t.Fatal("one captured candidate required")
	}
	return s, row.Report.Quality.Candidates[0], row.Review.Decisions[0]
}
func contextJSONR05(c CandidateRecord) map[string]interface{} {
	var doc map[string]interface{}
	json.Unmarshal(JSON(c), &doc)
	w, _ := doc["host_function_contract_r05"].(map[string]interface{})
	return w
}
func hasCheckR05(checks []string, code string) bool {
	return strings.Contains(strings.Join(checks, ","), code)
}
func stringPointerR05(s string) *string { return &s }
func functionFindingR05(t *testing.T, s Snapshot, name string) Finding {
	t.Helper()
	x := indexFlows211(s)
	if x == nil || len(x.functions[name]) != 1 {
		t.Fatal("unique inert function source required")
	}
	f := x.functions[name][0]
	return Finding{Category: "CM-G05", Evidence: f.unit.evidence(f.decl), Reason: "返回的规范十进制字符串与输入一致。"}
}
func correctedDecisionR05(id string, d ReviewDecision) ReviewDecision {
	if id == "f9ab649097cc" {
		d.Basis = "原始 n 先通过 [2,4095] 检查，再窄化到 int16；该区间完全落在 int16 范围内，所以保持数值。ParseInt 接受 +0002，FormatInt 输出 2，输出是规范十进制文本，不保证与原始输入逐字相同；仅撤销这个窄化候选，未执行源码或证明完整合约安全。"
		return d
	}
	d.Disposition = "revise"
	d.Basis = "Core 中 b+amount 缺少接收方溢出检查；a=1、b=9223372036854775807、amount=1 时通过非负与余额守卫，右侧结果按 int64 算术回绕为负。此为源码算术及拟写变量，不证明实际SDK应用、链上余额、提交或回滚。"
	d.Patch = &ReviewPatch{
		Reason:        stringPointerR05(d.Basis),
		Preconditions: stringPointerR05("from 与 to 均非空且不同；相关调用与求值正常返回；两次 GetState 返回可解析的十进制余额且错误为nil；a、b、amount 均由 ParseInt(…,10,64) 成功解析，a=1、b=9223372036854775807、amount=1。若进一步讨论到达第二次 PutState，第一笔 PutState 必须返回nil错误；到达 Success 还要求第二笔 PutState 返回nil错误。这些是条件，不是执行或持久化观测。"),
		Suggestion:    stringPointerR05("在 Core 中保留非负和 a>=amount 守卫（零值仍允许），之后计算前用 b>math.MaxInt64-amount 检查接收方溢出；失败由 Core 返回 (0,0,普通error)。由 submit 保留现有 Core err 检查并构造 chain.Error 响应，在两次 PutState 前拒绝。保留全部 GetState、ParseInt 和两次 PutState 错误检查与立即返回，以及原账户和成功返回；补丁未生成、未编译、未执行。"),
	}
	return d
}
func TestDeliveryR05CapturedBadFieldsBlocked(t *testing.T) {
	for _, tc := range []struct{ id, code string }{{"f2e2d550cf54", "HELPER_SDK_RESPONSE_RETURN_CONTEXT_UNRESOLVED_R05"}, {"f9ab649097cc", "CANONICAL_DECIMAL_TEXT_IDENTITY_CONTRADICTED_R05"}} {
		t.Run(tc.id, func(t *testing.T) {
			s, c, d := contractCaseR05(t, tc.id)
			out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if e != nil || len(out) != 1 || out[0].Disposition != "unresolved" || !hasCheckR05(out[0].Checks, tc.code) {
				t.Fatal("bad prose not blocked", e, JSON(out))
			}
			if contextJSONR05(out[0]) == nil {
				t.Fatal("missing recomputed source context")
			}
			plan := buildRepairFieldPlan(s, out[0])
			if !strings.Contains(string(JSON(plan)), tc.code) {
				t.Fatal("repair feedback lost failed field")
			}
		})
	}
}
func TestDeliveryR05DecimalCountermodelAndCorrectedWithdrawal(t *testing.T) {
	s, c, d := contractCaseR05(t, "f9ab649097cc")
	d = correctedDecisionR05("f9ab649097cc", d)
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].Disposition != "withdraw" || len(out[0].Checks) != 0 {
		t.Fatal("correct numeric withdrawal rejected", e, JSON(out))
	}
	w := contextJSONR05(out[0])
	if w == nil || w["source_digest"] != s.Digest {
		t.Fatal("unbound function context")
	}
	n, ok := w["source_decimal_countermodel"].(map[string]interface{})
	if !ok || n["input_text"] != "+0002" || n["formatted_output_text"] != "2" || n["numeric_value_preserved"] != true || n["input_text_preserved"] != false {
		t.Fatal("countermodel wrong", n)
	}
	for _, raw := range n["source_evidence"].([]interface{}) {
		var ev Evidence
		json.Unmarshal(JSON(raw), &ev)
		if ValidateEvidence(s, ev) != nil {
			t.Fatal("evidence invalid")
		}
	}
	for _, text := range []string{
		"数值保持不变，输出规范化文本；+0002 规范化为 2。",
		"不能声称返回的规范十进制字符串与输入一致。",
		"旧说明‘返回的规范十进制字符串与输入一致’是错误的，不能作为逐字相等证明。",
	} {
		t.Run(text, func(t *testing.T) {
			f := c.Draft
			f.Reason = text
			if fs := sourceRepairFieldFailures242(s, f, ""); len(fs) != 0 {
				t.Fatal("accurate/negative scope rejected", JSON(fs))
			}
		})
	}
}
func TestDeliveryR05ReturnContextControls(t *testing.T) {
	s, c, _ := contractCaseR05(t, "f2e2d550cf54")
	for _, text := range []string{
		"在 Core 中检查溢出并返回普通 error；由 submit 检查后返回 chain.Error，保留读写错误处理。",
		"不要在 Core 中直接返回 chain.Error，Core 返回普通 error，由 submit 转成响应。",
		"在 Core 中保留检查并返回普通error；SDK状态与建议补丁未测试。",
	} {
		t.Run(text, func(t *testing.T) {
			f := c.Draft
			f.Suggestion = text
			fs := sourceRepairFieldFailures242(s, f, "")
			for _, v := range fs {
				if strings.Contains(v.Check, "_R05") {
					t.Fatal("correct boundary rejected", JSON(fs))
				}
			}
		})
	}
}
func TestDeliveryR05StaleContextNotTrusted(t *testing.T) {
	s, c, d := contractCaseR05(t, "f9ab649097cc")
	d = correctedDecisionR05("f9ab649097cc", d)
	var doc map[string]interface{}
	json.Unmarshal(JSON(c), &doc)
	doc["host_function_contract_r05"] = map[string]interface{}{"source_digest": "foreign", "source_result_types": []string{"protogo.Response"}}
	json.Unmarshal(JSON(doc), &c)
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	w := contextJSONR05(out[0])
	if e != nil || w == nil || w["source_digest"] != s.Digest {
		t.Fatal("persisted proof trusted", e, w)
	}
}
func TestDeliveryR05OccurrenceAndCallerNameDoNotBypass(t *testing.T) {
	s, c, _ := contractCaseR05(t, "f9ab649097cc")
	for _, text := range []string{
		"不能声称返回的规范十进制字符串与输入一致，但返回的规范十进制字符串与输入一致。",
		"旧说明‘返回的规范十进制字符串与输入一致’不是错误的。",
	} {
		t.Run(text, func(t *testing.T) {
			f := c.Draft
			f.Reason = text
			found := false
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				found = found || v.Check == "CANONICAL_DECIMAL_TEXT_IDENTITY_CONTRADICTED_R05"
			}
			if !found {
				t.Fatal("neighboring criticism suppressed assertion")
			}
		})
	}
	s, c, _ = contractCaseR05(t, "f2e2d550cf54")
	for _, text := range []string{"在 Core 中供 submit 调用时直接返回 chain.Error。", "在 Core 中由 submit 调用时直接返回 chain.Error。"} {
		t.Run(text, func(t *testing.T) {
			f := c.Draft
			f.Suggestion = text
			found := false
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				found = found || v.Check == "HELPER_SDK_RESPONSE_RETURN_CONTEXT_UNRESOLVED_R05"
			}
			if !found {
				t.Fatal("irrelevant caller-name mention bypassed return context")
			}
		})
	}
}
func TestDeliveryR05UnknownDecimalShapesNotGivenCountermodels(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string){
		"hex formatting": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], "int64(narrowed),10", "int64(narrowed),16")
		},
		"normalized parse input": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], "strconv.ParseInt(body,10,64)", "strconv.ParseInt(strings.TrimSpace(body),10,64)")
			f["core.go"] = strings.ReplaceAll(f["core.go"], `"strconv";`, `"strconv";"strings";`)
		},
		"extra input guard": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], "n,err:=", "if body==\"+0002\"{return \"\",errors.New(\"input\")};n,err:=")
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := replayFixtureR04(t, "f9ab649097cc", mutate)
			f := functionFindingR05(t, s, "Core")
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				if strings.Contains(v.Check, "_R05") {
					t.Fatal("unknown shape countermodel invented")
				}
			}
			plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
			var doc map[string]interface{}
			json.Unmarshal(JSON(plan), &doc)
			if doc["host_function_contract_r05"] != nil {
				t.Fatal("unknown decimal shape borrowed proof")
			}
		})
	}
}
func TestDeliveryR05FourWorkerSourceIsolation(t *testing.T) {
	for _, name := range []string{"EncodeA", "EncodeB", "EncodeC", "EncodeD"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, s := replayFixtureR04(t, "f9ab649097cc", func(f map[string]string) {
				for k, v := range f {
					f[k] = strings.ReplaceAll(v, "Core", name)
				}
			})
			f := functionFindingR05(t, s, name)
			fs := sourceRepairFieldFailures242(s, f, "")
			found := false
			for _, v := range fs {
				found = found || v.Check == "CANONICAL_DECIMAL_TEXT_IDENTITY_CONTRADICTED_R05"
			}
			if !found {
				t.Fatal("isolated context lost")
			}
			plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
			var raw map[string]interface{}
			json.Unmarshal(JSON(plan), &raw)
			w, _ := raw["host_function_contract_r05"].(map[string]interface{})
			if w == nil || w["function"] != name || w["source_digest"] != s.Digest {
				t.Fatal("source cache crossed workers")
			}
		})
	}
}
func TestDeliveryR05FullPipelineScriptedCorrections(t *testing.T) {
	results := []map[string]interface{}{}
	for _, id := range []string{"f2e2d550cf54", "f9ab649097cc"} {
		t.Run(id, func(t *testing.T) {
			row := replayRowR04(t, id)
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				if calls > 2 {
					t.Fatal("unexpected scripted repair")
				}
				if prompt == discoveryContract {
					return Usage{Requests: 1}, json.Unmarshal(JSON(row.Discovery), out)
				}
				data := in.(map[string]interface{})
				if data["source_function_contracts_r05"] == nil {
					t.Fatal("source context not supplied")
				}
				review := row.Review
				review.Decisions = append([]ReviewDecision{}, review.Decisions...)
				for i, d := range review.Decisions {
					review.Decisions[i] = correctedDecisionR05(id, d)
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(review), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: id, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if e != nil || calls != 2 || r.Quality.Execution != "COMPLETE" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("scripted correction rejected", e, JSON(r))
			}
			results = append(results, map[string]interface{}{"case_id": id, "scripted_callbacks": calls, "real_provider_requests": 0, "report": r})
		})
	}
	if p := os.Getenv("AUDIT_DELIVERY_R05_SCRIPTED"); p != "" {
		if e := os.WriteFile(p, JSON(results), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestDeliveryR05Captured16ProtocolReplay(t *testing.T) {
	var rows []capturedRejectedList223
	raw, e := os.ReadFile(archivedFixturePath(t, "AUDIT_DELIVERY_R02_FIXTURE"))
	if e != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 16 {
		t.Fatal("all16 required")
	}
	results := []map[string]interface{}{}
	for _, row := range rows {
		t.Run(row.CaseID, func(t *testing.T) {
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, out interface{}) (Usage, error) {
				calls++
				if calls > 2 {
					t.Fatal("do not invent old-tape repair outputs")
				}
				v := interface{}(row.Review)
				if prompt == discoveryContract {
					v = row.Discovery
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if e != nil {
				t.Fatal(e)
			}
			if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("scope changed")
			}
			cats := []string{}
			for _, f := range r.Findings {
				cats = append(cats, f.Category)
			}
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "scripted_callbacks": calls, "execution": r.Quality.Execution, "categories": cats, "report": r})
		})
	}
	if p := os.Getenv("AUDIT_DELIVERY_R05_REPLAY"); p != "" {
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(map[string]interface{}{"scope": "Unchanged old replies, no ID remapping or correction invention", "results": results, "new_provider_requests": 0}); e != nil {
			t.Fatal(e)
		}
	}
}
