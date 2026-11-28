package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func replayRowR04(t *testing.T, id string) capturedRejectedList223 {
	t.Helper()
	raw, e := os.ReadFile(archivedFixturePath(t, "AUDIT_DELIVERY_R02_FIXTURE"))
	if e != nil {
		t.Fatal(e)
	}
	var rows []capturedRejectedList223
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 16 {
		t.Fatal("all16 fixture required")
	}
	for _, r := range rows {
		if r.CaseID == id {
			return r
		}
	}
	t.Fatal("case missing", id)
	return capturedRejectedList223{}
}
func replayFixtureR04(t *testing.T, id string, mutate func(map[string]string)) (string, Snapshot) {
	t.Helper()
	row := replayRowR04(t, id)
	files := map[string]string{}
	for _, f := range row.SourceFiles {
		files[f.Path] = f.Source
	}
	if mutate != nil {
		mutate(files)
	}
	dir := t.TempDir()
	for name, data := range files {
		if !SafeRelative(name) {
			t.Fatal("unsafe fixture")
		}
		p := filepath.Join(dir, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0700)
		if e := os.WriteFile(p, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return dir, currentSnapshot207(t, s)
}
func oneReplayCheckR04(t *testing.T, s Snapshot) BusinessCheck {
	t.Helper()
	checks := checkReplayRequirements(s)
	if len(checks) != 1 {
		t.Fatal("one policy required", len(checks))
	}
	return checks[0]
}
func helperJSONR04(c BusinessCheck) map[string]interface{} {
	var raw map[string]interface{}
	json.Unmarshal(JSON(c), &raw)
	w, _ := raw["source_helper_return_r04"].(map[string]interface{})
	return w
}
func scriptedBusinessDecisionR04(c BusinessCheck) BusinessDecision {
	d := BusinessDecision{ID: c.ID, EvidenceIDs: []string{c.ID}, CauseIDs: []string{}, RepairActions: []string{}, Disposition: "unresolved",
		Basis: "旧源码工具未建立此辅助路径，保持未决。", Preconditions: "固定源码条件分析，未执行目标或SDK。", Suggestion: "继续核对辅助函数与原有读写错误处理。"}
	if c.SourceStatus == "GUARD_AND_MARKER_PRESENT" {
		d.Disposition = "source_consistent"
		d.Basis = "读取标记后，Core 对非空旧标记返回错误，submit 在写入前检查；正常无重复路径返回固定非空标记。仅符合声明的顺序源码形状，不代表完整防重放安全。"
		d.Preconditions = "GetArgs 正常返回；GetState 返回空标记且错误为nil；Core 正常返回；两次 PutState 错误均为nil，再到达源码 Success；未验证实际应用或提交。"
		d.Suggestion = "保留现有非空标记、读后判重和写前拒绝顺序、所有 GetState/PutState 错误检查与立即返回，以及原始标识/载荷返回；未执行补丁。"
	} else if c.SourceStatus == "DECLARED_GUARD_MISSING" {
		d.Disposition = "candidate_violation"
		d.Basis = "Core 的旧标记非空守卫已存在；空 id 在旧标记为空的正常条件路径返回空 marker，随后拟写空标记，未满足显式非空标记策略。SDK与链上效果未观察。"
		d.Preconditions = "id==\"\"；GetArgs 正常返回；GetState 返回空标记且错误为nil；Core 正常返回；两次 PutState 均返回nil错误，再到达源码 Success；不证明实际应用或提交。"
		d.Suggestion = "将 chain.Instance.PutState(\"seen\",id,marker) 替换为 chain.Instance.PutState(\"seen\",id,\"processed\")；使用非空常量标记；保留现有判重和写前拒绝、所有读取/写入错误检查与立即返回；保留空标识、原始载荷与返回，不新增写操作；补丁未测试。"
		seen := map[string]bool{}
		for _, cause := range c.Causes {
			d.CauseIDs = append(d.CauseIDs, cause.ID)
			if !seen[cause.Repair] {
				seen[cause.Repair] = true
				d.RepairActions = append(d.RepairActions, cause.Repair)
			}
		}
	}
	return d
}

func TestDeliveryR04HelperSourcePositiveAndNegative(t *testing.T) {
	for _, tc := range []struct{ id, status string }{{"89c6c7e4809b", "DECLARED_GUARD_MISSING"}, {"db3d7b9f1d5e", "GUARD_AND_MARKER_PRESENT"}} {
		t.Run(tc.id, func(t *testing.T) {
			_, s := replayFixtureR04(t, tc.id, nil)
			c := oneReplayCheckR04(t, s)
			if c.SourceStatus != tc.status || c.ToolVersion != ReplayCoverageVersion226 {
				t.Fatal("helper source coverage", c.SourceStatus, c.Checks)
			}
			w := helperJSONR04(c)
			if w == nil || w["source_digest"] != s.Digest || w["actor"] != "HOST_REPLAY_HELPER_VERIFIER" {
				t.Fatal("source attribution missing")
			}
			if strings.Contains(c.Scope, "before state API invocation") || !strings.Contains(c.Scope, "precedes protected writes") {
				t.Fatal("read/write order scope wrong")
			}
			if tc.status == "DECLARED_GUARD_MISSING" && (len(c.Causes) != 1 || c.Causes[0].Code != emptyMarkerInputCause226) {
				t.Fatal("empty-input cause not bound", c.Causes)
			}
		})
	}
}

func TestDeliveryR04HelperUnknownShapesStayUnresolved(t *testing.T) {
	mutations := map[string]func(map[string]string){
		"wrong helper previous": func(f map[string]string) {
			f["handler.go"] = strings.ReplaceAll(f["handler.go"], "Core(id,old)", "Core(id,id)")
		},
		"unchecked read": func(f map[string]string) {
			f["handler.go"] = strings.Replace(f["handler.go"], `if err!=nil{return chain.Error(err.Error())};`, "", 1)
		},
		"wrong duplicate operand": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], `if previous!=""`, `if id!=""`)
		},
		"duplicate returns nil": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], `errors.New("duplicate")`, `nil`)
		},
		"dynamic helper result": func(f map[string]string) {
			f["core.go"] = strings.ReplaceAll(f["core.go"], `return id,nil`, `return id+previous,nil`)
		},
		"wrong read namespace": func(f map[string]string) {
			f["handler.go"] = strings.ReplaceAll(f["handler.go"], `GetState("seen",id)`, `GetState("other",id)`)
		},
		"SDK replacement": func(f map[string]string) {
			f["go.mod"] += "\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./other\n"
		},
		"extra write": func(f map[string]string) {
			f["handler.go"] = strings.ReplaceAll(f["handler.go"], `marker,err:=Core`, `_ = chain.Instance.PutState("extra","k","v");marker,err:=Core`)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			_, s := replayFixtureR04(t, "89c6c7e4809b", mutate)
			c := oneReplayCheckR04(t, s)
			if c.SourceStatus != "UNSUPPORTED_FLOW" || helperJSONR04(c) != nil {
				t.Fatal("unknown path borrowed helper authority", c.SourceStatus, c.Checks)
			}
		})
	}
}

func TestDeliveryR04FullAuditWithScriptedCurrentDecisions(t *testing.T) {
	reports := []map[string]interface{}{}
	for _, id := range []string{"89c6c7e4809b", "db3d7b9f1d5e"} {
		t.Run(id, func(t *testing.T) {
			row := replayRowR04(t, id)
			dir, _ := materializeRejectedSource223(t, row)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
				calls++
				if calls > 2 {
					t.Fatal("unexpected repair request")
				}
				if prompt == discoveryContract {
					return Usage{Requests: 1}, json.Unmarshal(JSON(row.Discovery), out)
				}
				data := in.(map[string]interface{})
				if data["business_helper_return_obligations_r04"] == nil {
					t.Fatal("helper obligations not supplied")
				}
				v := ReviewOutput{Decisions: []ReviewDecision{}, BusinessDecisions: []BusinessDecision{}}
				for _, c := range data["business_checks"].([]BusinessCheck) {
					v.BusinessDecisions = append(v.BusinessDecisions, scriptedBusinessDecisionR04(c))
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: id, Mode: "audit", Model: qualityTestConfig()}, caller)
			if e != nil || calls != 2 || r.Quality.Execution != "COMPLETE" || len(r.Quality.BusinessChecks) != 1 {
				t.Fatalf("scripted integration err=%v calls=%d report=%s", e, calls, JSON(r))
			}
			want := "SOURCE_CONSISTENT_REVIEW_REQUIRED"
			if id == "89c6c7e4809b" {
				want = "CANDIDATE_VIOLATION_REVIEW_REQUIRED"
			}
			if r.Quality.BusinessChecks[0].Status != want || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("decision or approval scope", r.Quality.BusinessChecks[0].Status)
			}
			reports = append(reports, map[string]interface{}{"case_id": id, "report": r, "scripted_callbacks": calls, "real_provider_requests": 0})
		})
	}
	if path := os.Getenv("AUDIT_DELIVERY_R04_SCRIPTED"); path != "" {
		if e := os.WriteFile(path, JSON(reports), 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestDeliveryR04FourWorkerSourceIsolation(t *testing.T) {
	for _, local := range []string{"receiptA", "receiptB", "receiptC", "receiptD"} {
		local := local
		t.Run(local, func(t *testing.T) {
			t.Parallel()
			_, s := replayFixtureR04(t, "89c6c7e4809b", func(f map[string]string) {
				r := strings.NewReplacer("id,body:=", local+",body:=", `GetState("seen",id)`, `GetState("seen",`+local+`)`, "Core(id,old)", "Core("+local+",old)",
					`PutState("values",id,body)`, `PutState("values",`+local+`,body)`, `PutState("seen",id,marker)`, `PutState("seen",`+local+`,marker)`)
				f["handler.go"] = r.Replace(f["handler.go"])
			})
			c := oneReplayCheckR04(t, s)
			w := helperJSONR04(c)
			if w == nil || w["identifier_local"] != local || w["source_digest"] != s.Digest {
				t.Fatal("cross-worker source binding")
			}
			d := scriptedBusinessDecisionR04(c)
			d.Suggestion = strings.ReplaceAll(d.Suggestion, ",id,", ","+local+",")
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
				t.Fatal("isolated decision failed", e)
			}
			var doc map[string]interface{}
			json.Unmarshal(JSON(c), &doc)
			doc["source_helper_return_r04"].(map[string]interface{})["source_digest"] = "foreign-source"
			var forged BusinessCheck
			json.Unmarshal(JSON(doc), &forged)
			out, e = applyBusinessReview(s, []BusinessCheck{forged}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || out[0].Status != "UNRESOLVED" {
				t.Fatal("foreign witness accepted")
			}
		})
	}
}

func TestDeliveryR04AdviceAndBindingChecksRetained(t *testing.T) {
	_, s := replayFixtureR04(t, "89c6c7e4809b", nil)
	c := oneReplayCheckR04(t, s)
	if helperJSONR04(c) == nil {
		t.Fatal("new binding required")
	}
	for name, edit := range map[string]func(*BusinessDecision){
		"empty identifier as marker": func(d *BusinessDecision) {
			d.Suggestion = `将标记写入改为 chain.Instance.PutState("seen",id,id)，保留全部读取和写入错误处理。`
		},
		"reject empty identifier": func(d *BusinessDecision) { d.Suggestion += `增加 id 的非空检查，拒绝空 id。` },
		"missing argument panic":  func(d *BusinessDecision) { d.Basis += `GetArgs 缺少参数时会发生越界 panic。` },
		"error means no write": func(d *BusinessDecision) {
			d.Preconditions = `GetState 和 PutState 均返回非nil错误，但仍到达 Success。`
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := scriptedBusinessDecisionR04(c)
			edit(&d)
			out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
			if e == nil || out[0].Status != "UNRESOLVED" {
				t.Fatal("incorrect advice accepted", JSON(out))
			}
		})
	}
	var doc map[string]interface{}
	json.Unmarshal(JSON(c), &doc)
	doc["source_causes"] = []interface{}{}
	var forged BusinessCheck
	json.Unmarshal(JSON(doc), &forged)
	d := scriptedBusinessDecisionR04(c)
	out, e := applyBusinessReview(s, []BusinessCheck{forged}, []BusinessDecision{d}, sdkReference(s))
	if e == nil || !strings.Contains(strings.Join(out[0].Checks, ","), "BUSINESS_HELPER_SOURCE_NOT_BOUND_R04") {
		t.Fatal("forged source causes accepted")
	}
}

func TestDeliveryR04IdentifierLocalCanDifferFromArgumentKey(t *testing.T) {
	_, s := replayFixtureR04(t, "89c6c7e4809b", func(f map[string]string) {
		r := strings.NewReplacer("id,body:=", "receipt,data:=", `GetState("seen",id)`, `GetState("seen",receipt)`, "Core(id,old)", "Core(receipt,old)",
			`PutState("values",id,body)`, `PutState("values",receipt,data)`, `PutState("seen",id,marker)`, `PutState("seen",receipt,marker)`, `[]byte(body)`, `[]byte(data)`)
		f["handler.go"] = r.Replace(f["handler.go"])
	})
	c := oneReplayCheckR04(t, s)
	w := helperJSONR04(c)
	if c.SourceStatus != "DECLARED_GUARD_MISSING" || w == nil || w["identifier_argument_key"] != "id" || w["identifier_local"] != "receipt" {
		t.Fatal("argument-key/local binding lost")
	}
	d := scriptedBusinessDecisionR04(c)
	d.Suggestion = strings.ReplaceAll(d.Suggestion, ",id,", ",receipt,")
	out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
	if e != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal("source-local marker advice rejected", e, JSON(out))
	}
}

func TestDeliveryR04OldResponsesAreNotRelabeledAsNewReviews(t *testing.T) {
	row := replayRowR04(t, "89c6c7e4809b")
	_, s := replayFixtureR04(t, row.CaseID, nil)
	c := oneReplayCheckR04(t, s)
	out, e := applyBusinessReview(s, []BusinessCheck{c}, row.Review.BusinessDecisions, sdkReference(s))
	if e == nil || out[0].Status != "UNRESOLVED" {
		t.Fatal("old tool-context response falsely accepted")
	}
}

func TestDeliveryR04Captured16ProtocolReplay(t *testing.T) {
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
				v := interface{}(row.Review)
				if prompt == discoveryContract {
					v = row.Discovery
				}
				if calls > 2 {
					t.Fatal("old-tape protocol replay must not invent correction outputs")
				}
				return Usage{Requests: 1}, json.Unmarshal(JSON(v), out)
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: row.CaseID, Mode: "audit", Model: qualityTestConfig(), DisableReviewRepairForEvaluation: true}, caller)
			if e != nil {
				t.Fatal(e)
			}
			cats := []string{}
			for _, f := range r.Findings {
				cats = append(cats, f.Category)
			}
			if r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("approval scope widened")
			}
			results = append(results, map[string]interface{}{"case_id": row.CaseID, "scripted_callbacks": calls, "execution": r.Quality.Execution, "categories": cats, "report": r})
		})
	}
	if path := os.Getenv("AUDIT_DELIVERY_R04_REPLAY"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if e = json.NewEncoder(f).Encode(map[string]interface{}{"scope": "Old response protocol compatibility only; no new inference or ID remapping", "new_provider_requests": 0, "results": results}); e != nil {
			t.Fatal(e)
		}
	}
}
