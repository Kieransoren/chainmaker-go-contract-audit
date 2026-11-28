package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func helperCaseR06(t *testing.T, id string) (Snapshot, CandidateRecord, ReviewDecision) {
	t.Helper()
	row := replayRowR04(t, id)
	_, s := replayFixtureR04(t, id, nil)
	if row.Report.Quality == nil || len(row.Report.Quality.Candidates) != 1 || len(row.Review.Decisions) != 1 {
		t.Fatal("one candidate required")
	}
	return s, row.Report.Quality.Candidates[0], row.Review.Decisions[0]
}
func helperJSONR06(c CandidateRecord) map[string]interface{} {
	var raw map[string]interface{}
	json.Unmarshal(JSON(c), &raw)
	w, _ := raw["host_helper_context_r06"].(map[string]interface{})
	return w
}
func correctedDecisionR06(id string, d ReviewDecision) ReviewDecision {
	if id != "002cc397e008" && id != "13c2acb3094b" {
		return correctedDecisionR05(id, d)
	}
	d.Disposition = "revise"
	if id == "002cc397e008" {
		d.Basis = "Core 使用被调用的 os.LookupEnv 回调；当其 present 为真且 strings.TrimSpace(v) 非空并不等于 \"fixed\" 时，条件计算的 payload 才不同于源码 fixed/ 回退值。同一 body 下，不同的有效前缀可能产生跨调用/节点不同的 payload；同一次 publish 给 PutState 与 Success 的是同一个 value，不是二者彼此不一致。这里只建立源码依赖和拟写值，不证明实际SDK应用、链状态或提交。"
		d.Patch = &ReviewPatch{Reason: stringPointerR05(d.Basis), Preconditions: stringPointerR05("相关调用及求值正常返回；lookup 返回 present=true；strings.TrimSpace(v) 非空且不等于 \"fixed\"；比较时 body 固定。publish 的 PutState 返回nil错误是随后到达源码 Success 的条件，并非观测到的写入或提交。"), Suggestion: stringPointerR05("按声明固定使用 \"fixed/\" 加原始 body，移除宿主环境对回执前缀的影响。保留 publish 的 PutState 错误检查与立即返回，保留同一 value 的成功返回和原始 body，不增加输入限制；建议补丁未生成、未编译、未执行。")}
	} else {
		key := strings.Repeat("ab", 32)
		d.Basis = "声明策略是 match=all；源码 Core 用 || 允许公钥或组织之一匹配。只匹配一项时（A xor B），在身份读取错误均为nil且后续调用正常返回的条件下，可到达 publish 的拟写路径，违反声明的同时匹配要求。两项都匹配属于合法情况；没有观测身份真实性、实际SDK应用或账本提交。"
		d.Patch = &ReviewPatch{Reason: stringPointerR05(d.Basis), Preconditions: stringPointerR05("调用 submit 的条件路径；GetSenderPk 与 GetSenderOrgId 均返回nil错误，身份恰好只匹配一项（A xor B）；相关调用和求值正常返回。若进一步讨论源码 Success，还要求 publish 的 PutState 返回nil错误；不证明身份真实性、实际持久化或提交。"), Suggestion: stringPointerR05("将 Core 谓词改为：return pk==\"" + key + "\" && org==\"unit.alpha.demo\"，完整字面量保持不变。保留 authorize 两次身份读取的错误检查与立即返回；保留 submit 对 authorize 错误的拒绝，确保写入前返回 chain.Error；保留 publish 的 PutState 错误检查与立即返回及原始载荷和成功返回。补丁未生成、未编译、未执行。")}
	}
	return d
}
func TestDeliveryR06KnownBadRepliesBlocked(t *testing.T) {
	for _, tc := range []struct{ id, code string }{{"002cc397e008", "ENV_HELPER_"}, {"13c2acb3094b", "IDENTITY_ADVICE_BOUND_LITERAL_CHANGED"}} {
		t.Run(tc.id, func(t *testing.T) {
			s, c, d := helperCaseR06(t, tc.id)
			out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if e != nil || len(out) != 1 || out[0].Disposition != "unresolved" || !hasCheckR05(out[0].Checks, tc.code) {
				t.Fatal("original bad reply accepted", e, string(JSON(out)))
			}
			w := helperJSONR06(out[0])
			if w == nil || w["source_digest"] != s.Digest || w["sdk_reference_sha256"] != sdkReference(s).InterfaceSHA {
				t.Fatal("missing pinned helper context")
			}
			plan := buildRepairFieldPlan(s, out[0])
			if !strings.Contains(string(JSON(plan)), "host_helper_context_r06") {
				t.Fatal("repair context missing")
			}
		})
	}
}
func TestDeliveryR06EnvironmentFiniteCountermodels(t *testing.T) {
	s, c, d := helperCaseR06(t, "002cc397e008")
	d = correctedDecisionR06("002cc397e008", d)
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].Disposition != "revise" || len(out[0].Checks) != 0 {
		t.Fatal("accurate environment explanation rejected", e, string(JSON(out)))
	}
	w := helperJSONR06(out[0])
	if w == nil {
		t.Fatal("environment proof missing")
	}
	env := w["environment"].(map[string]interface{})
	cases := env["finite_source_cases"].([]interface{})
	if len(cases) != 4 {
		t.Fatal("finite case denominator")
	}
	for i, raw := range cases {
		v := raw.(map[string]interface{})
		want := i == 2
		if v["differs_from_fallback_payload"] != want {
			t.Fatal("presence/raw difference incorrectly treated as effective difference")
		}
	}
	p := w["publisher"].(map[string]interface{})
	if p["same_source_value_for_write_and_success"] != true {
		t.Fatal("same-run payload relation lost")
	}
	for _, text := range []string{"同一次调用的拟写值与成功响应不一定不同；未观察执行。", "不能声称写入账本的值与返回响应不一致。"} {
		t.Run(text, func(t *testing.T) {
			f := patchFinding(c.Draft, d.Patch)
			f.Reason = text
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				if strings.Contains(v.Check, "_R06") {
					t.Fatal("negative source claim rejected", string(JSON(v)))
				}
			}
		})
	}
}
func TestDeliveryR06IdentityFullLiteralAndErrorAdvice(t *testing.T) {
	s, c, d := helperCaseR06(t, "13c2acb3094b")
	d = correctedDecisionR06("13c2acb3094b", d)
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].Disposition != "revise" || len(out[0].Checks) != 0 {
		t.Fatal("complete identity repair rejected", e, string(JSON(out)))
	}
	w := helperJSONR06(out[0])
	if w == nil {
		t.Fatal("identity source bridge missing")
	}
	id := w["identity"].(map[string]interface{})
	if id["declared_match"] != "all" || id["source_matching_operator"] != "||" {
		t.Fatal("policy/source operator confused")
	}
	cases := id["four_equality_classes"].([]interface{})
	bad := 0
	for _, raw := range cases {
		v := raw.(map[string]interface{})
		if v["source_helper_allows"] == true && v["declared_policy_allows"] == false {
			bad++
		}
	}
	if len(cases) != 4 || bad != 2 {
		t.Fatal("Boolean countermodels wrong")
	}
	for name, edit := range map[string]func(*ReviewDecision){"abbreviated literal": func(d *ReviewDecision) {
		*d.Patch.Suggestion = strings.ReplaceAll(*d.Patch.Suggestion, strings.Repeat("ab", 32), "abab...")
	}, "drop write error": func(d *ReviewDecision) {
		*d.Patch.Suggestion = "将 Core 的 || 改为 &&；保留身份读取错误处理。"
	}} {
		t.Run(name, func(t *testing.T) {
			_, c, original := helperCaseR06(t, "13c2acb3094b")
			d := correctedDecisionR06("13c2acb3094b", original)
			edit(&d)
			out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if e != nil || out[0].Disposition != "unresolved" {
				t.Fatal("bad repair accepted")
			}
		})
	}
}
func TestDeliveryR06ConditionVariableAndNeighborScopes(t *testing.T) {
	s, c, original := helperCaseR06(t, "002cc397e008")
	d := correctedDecisionR06("002cc397e008", original)
	for _, pre := range []string{"strings.TrimSpace(other) != \"fixed\"；PutState返回nil错误。", "不要求 strings.TrimSpace(v) != \"fixed\"；PutState返回nil错误。"} {
		t.Run(pre, func(t *testing.T) {
			f := patchFinding(c.Draft, d.Patch)
			f.Reason = "该结果偏离声明行为。"
			f.Preconditions = pre
			found := false
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				found = found || v.Check == "ENV_HELPER_EFFECTIVE_PREFIX_CONDITION_UNSPECIFIED_R06"
			}
			if !found {
				t.Fatal("foreign or denied prefix condition accepted")
			}
		})
	}
	for _, text := range []string{"不能声称写入账本的值与返回响应不一致，但写入账本的值与返回响应不一致。", "旧说明‘写入账本的值与返回响应不一致’不是错误的。"} {
		t.Run(text, func(t *testing.T) {
			f := patchFinding(c.Draft, d.Patch)
			f.Reason = text
			found := false
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				found = found || v.Check == "ENV_HELPER_WRITE_RETURN_COMPARISON_UNRESOLVED_R06"
			}
			if !found {
				t.Fatal("neighboring negation suppressed assertion")
			}
		})
	}
}
func TestDeliveryR06UnknownHelperShapesNoBridge(t *testing.T) {
	for name, tc := range map[string]struct {
		id     string
		mutate func(map[string]string)
	}{
		"different success value": {"002cc397e008", func(f map[string]string) {
			f["entry.go"] = strings.ReplaceAll(f["entry.go"], "Success([]byte(value))", "Success([]byte(\"other\"))")
		}},
		"uninvoked environment": {"002cc397e008", func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], "v,ok:=lookup()", "v,ok:=\"fixed\",true")
		}},
		"extra helper effect": {"002cc397e008", func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], "v,ok:=lookup()", "_ = lookup;v,ok:=lookup()")
		}},
		"unchecked identity error": {"13c2acb3094b", func(f map[string]string) {
			f["handler.go"] = strings.Replace(f["handler.go"], "if err!=nil{return err};", "", 1)
		}},
		"wrong identity argument": {"13c2acb3094b", func(f map[string]string) {
			f["handler.go"] = strings.ReplaceAll(f["handler.go"], "Core(pk,org)", "Core(pk,pk)")
		}},
		"changed full reference": {"13c2acb3094b", func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], strings.Repeat("ab", 32), "other")
		}},
		"SDK replacement": {"13c2acb3094b", func(f map[string]string) {
			f["go.mod"] += "\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./other\n"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := replayFixtureR04(t, tc.id, tc.mutate)
			row := replayRowR04(t, tc.id)
			c := row.Report.Quality.Candidates[0]
			name := "Core"
			x := indexFlows211(s)
			if x == nil {
				t.Fatal("mutation unexpectedly lost parseable source")
			}
			c.Draft.Evidence = x.functions[name][0].unit.evidence(x.functions[name][0].decl)
			plan := buildRepairFieldPlan(s, c)
			var doc map[string]interface{}
			json.Unmarshal(JSON(plan), &doc)
			if doc["host_helper_context_r06"] != nil {
				t.Fatal("unknown shape borrowed helper authority")
			}
		})
	}
}
func TestDeliveryR06AlternatePolicyAndPrefix(t *testing.T) {
	_, s := replayFixtureR04(t, "13c2acb3094b", func(f map[string]string) {
		f["audit-policy.json"] = strings.ReplaceAll(f["audit-policy.json"], `"all"`, `"any"`)
	})
	row := replayRowR04(t, "13c2acb3094b")
	plan := buildRepairFieldPlan(s, row.Report.Quality.Candidates[0])
	var doc map[string]interface{}
	json.Unmarshal(JSON(plan), &doc)
	w, _ := doc["host_helper_context_r06"].(map[string]interface{})
	if w == nil {
		t.Fatal("any-policy context missing")
	}
	id := w["identity"].(map[string]interface{})
	for _, raw := range id["four_equality_classes"].([]interface{}) {
		v := raw.(map[string]interface{})
		if v["source_helper_allows"] != v["declared_policy_allows"] {
			t.Fatal("any policy treated as all")
		}
	}
	_, s = replayFixtureR04(t, "002cc397e008", func(f map[string]string) {
		for k, v := range f {
			f[k] = strings.ReplaceAll(v, "fixed/", "receipt/")
		}
	})
	row = replayRowR04(t, "002cc397e008")
	x := indexFlows211(s)
	f := row.Report.Quality.Candidates[0].Draft
	f.Evidence = x.functions["Core"][0].unit.evidence(x.functions["Core"][0].decl)
	plan = buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	json.Unmarshal(JSON(plan), &doc)
	w, _ = doc["host_helper_context_r06"].(map[string]interface{})
	if w == nil || w["environment"].(map[string]interface{})["fallback_prefix"] != "receipt" {
		t.Fatal("fallback hardcoded to fixture")
	}
}
func TestDeliveryR06FourWorkerAndPersistedProofIsolation(t *testing.T) {
	for _, name := range []string{"ReadA", "ReadB", "ReadC", "ReadD"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, s := replayFixtureR04(t, "002cc397e008", func(f map[string]string) {
				for k, v := range f {
					f[k] = strings.ReplaceAll(v, "Core", name)
				}
			})
			row := replayRowR04(t, "002cc397e008")
			c := row.Report.Quality.Candidates[0]
			x := indexFlows211(s)
			c.Draft.Evidence = x.functions[name][0].unit.evidence(x.functions[name][0].decl)
			var doc map[string]interface{}
			json.Unmarshal(JSON(c), &doc)
			doc["host_helper_context_r06"] = map[string]interface{}{"source_digest": "foreign", "helper": "wrong"}
			json.Unmarshal(JSON(doc), &c)
			d := correctedDecisionR06("002cc397e008", row.Review.Decisions[0])
			out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
			if e != nil {
				t.Fatal(e)
			}
			w := helperJSONR06(out[0])
			if w == nil || w["source_digest"] != s.Digest || w["helper"] != name {
				t.Fatal("persisted or cross-worker context reused")
			}
			s.Manifest.Files[0].Data = append([]byte(" "), s.Manifest.Files[0].Data...)
			plan := buildRepairFieldPlan(s, c)
			doc = nil
			json.Unmarshal(JSON(plan), &doc)
			if doc["host_helper_context_r06"] != nil {
				t.Fatal("stale-source cache accepted")
			}
		})
	}
}
func TestDeliveryR06FullPipelineScriptedCorrections(t *testing.T) {
	results := []map[string]interface{}{}
	for _, id := range []string{"002cc397e008", "13c2acb3094b", "f2e2d550cf54", "f9ab649097cc"} {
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
				if id == "002cc397e008" || id == "13c2acb3094b" {
					if in.(map[string]interface{})["source_helper_contexts_r06"] == nil {
						t.Fatal("source helper context absent")
					}
				}
				v := row.Review
				v.Decisions = append([]ReviewDecision{}, v.Decisions...)
				for i, d := range v.Decisions {
					v.Decisions[i] = correctedDecisionR06(id, d)
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: id, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if e != nil || calls != 2 || r.Quality.Execution != "COMPLETE" || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("complete correction failed", e, string(JSON(r)))
			}
			results = append(results, map[string]interface{}{"case_id": id, "report": r, "scripted_callbacks": calls, "real_provider_requests": 0})
		})
	}
	if p := os.Getenv("AUDIT_DELIVERY_R06_SCRIPTED"); p != "" {
		if e := os.WriteFile(p, JSON(results), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestDeliveryR06Captured16ProtocolReplay(t *testing.T) {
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
					t.Fatal("do not invent correction output")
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
				t.Fatal("scope widened")
			}
			cats := []string{}
			for _, f := range r.Findings {
				cats = append(cats, f.Category)
			}
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "report": r, "execution": r.Quality.Execution, "categories": cats, "scripted_callbacks": calls})
		})
	}
	if p := os.Getenv("AUDIT_DELIVERY_R06_REPLAY"); p != "" {
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(map[string]interface{}{"scope": "Old unchanged replies, no remapping or invented correction", "results": results, "new_provider_requests": 0}); e != nil {
			t.Fatal(e)
		}
	}
}
