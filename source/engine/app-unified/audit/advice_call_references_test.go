package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const adviceReferenceCode = "SOURCE_ADVICE_CALL_ARGUMENT_UNBOUND"
const adviceBadReference = `按声明语义，record 应原样持久化本次 body。将 decorate 改为不依赖包级状态：直接返回 body（或删除 decorate 调用，persist(key, string(args["body"]))），移除 shard 包级变量。若确需跨交易保留历史前缀，应作为独立业务需求经审批后通过带错误检查的 GetState/PutState 显式读写链状态，并保留 storage.go 中 PutState 错误检查与失败返回。`
const adviceGoodReference = `将 decorate 函数体替换为 return body，保留 string 参数和返回签名，移除不再引用的 shard 变量；execute 调用点保持不变，保留 storage.go 原 PutState 错误检查和 chain.Error 返回。`

func adviceReferenceFinding(t *testing.T) (Snapshot, Finding) {
	s, r := preconditionEffectFixture(t)
	f := r.Findings[0]
	f.Reason = "包级 shard.last 的旧值参与本次字符串构造。"
	f.Preconditions = `同一进程前次 body 非空，本次 decorate 返回拼接值；persist 调用 chain.Instance.PutState("records",key,value) 返回 nil 错误后才返回 Success。`
	return s, f
}
func TestAdviceCallReferencesConditions(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"recorded", adviceBadReference, true},
		{"explicit-caller", `在 execute 中改为 persist(key,string(args["body"]))。`, true},
		{"two-missing", `在 execute 中改为 persist(key,missingBody)。`, true},
		{"correct-source-args", `在 execute 中改为 persist(string(args["key"]),string(args["body"]))。`, false},
		{"helper-body-only", adviceGoodReference, false},
		{"new-declaration", `先定义 key := string(args["key"]); 在 execute 中改为 persist(key,string(args["body"]))。`, false},
		{"later-described-declaration", `在 execute 中改为 persist(key,string(args["body"]))。该调用之前先定义 key := string(args["key"])。`, false},
		{"negated-declaration", `不要定义 key。 在 execute 中改为 persist(key,string(args["body"]))。`, true},
		{"quoted-declaration", `“定义 key”缺乏源码依据。 在 execute 中改为 persist(key,string(args["body"]))。`, true},
		{"callee-formal-is-not-caller-local", `在 execute 中改为 persist(string(args["key"]),body)。`, true},
		{"package-global", `在 execute 中改为 persist(string(args["key"]),shard.last)。`, false},
		{"unknown-selector-receiver", `在 execute 中改为 persist(string(args["key"]),absent.Value)。`, true},
		{"no-replacement-context", `persist(key,string(args["body"])) 是未定位的伪代码。`, false},
		{"negative-example", `在 execute 中不要使用 persist(key,string(args["body"]))。`, false},
		{"literal-key", `在 execute 中改为 persist("key",string(args["body"]))。`, false},
		{"quoted-criticism", `“在 execute 中改为 persist(key,string(args["body"]))”缺乏源码依据。`, false},
		{"unknown-callee", `在 execute 中改为 another(key,string(args["body"]))。`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.Suggestion = tc.text
			found := false
			for _, v := range sourceRepairFieldFailures242(s, f, "") {
				found = found || v.Check == adviceReferenceCode
			}
			if found != tc.bad {
				t.Fatalf("found=%v want=%v", found, tc.bad)
			}
			if tc.bad {
				plan := buildRepairFieldPlan(s, CandidateRecord{ID: "candidate-0001", Draft: f, Basis: "保留源码风险。"})
				var m map[string]json.RawMessage
				json.Unmarshal(JSON(plan), &m)
				var witnesses []struct {
					Source  string   `json:"source_digest"`
					Start   int      `json:"start_byte"`
					End     int      `json:"end_byte"`
					Quote   string   `json:"quote"`
					Unbound []string `json:"unbound_identifiers"`
					Caller  Evidence `json:"source_caller"`
					Call    Evidence `json:"source_call"`
					Callee  Evidence `json:"source_callee"`
				}
				if json.Unmarshal(m["host_advice_call_references"], &witnesses) != nil || len(witnesses) == 0 {
					t.Fatal("missing source-bound repair evidence")
				}
				for _, w := range witnesses {
					if w.Source != s.Digest || w.Start < 0 || w.End > len(tc.text) || tc.text[w.Start:w.End] != w.Quote || len(w.Unbound) == 0 || ValidateEvidence(s, w.Caller) != nil || ValidateEvidence(s, w.Call) != nil || ValidateEvidence(s, w.Callee) != nil {
						t.Fatal("invalid witness")
					}
				}
			}
		})
	}
}

func TestAdviceCallReferencesSourceBindings(t *testing.T) {
	for _, tc := range []struct {
		name, addition string
		bad            bool
	}{
		{"original", "", true},
		{"package-binding", "var key string\n", false},
		{"second-call-ambiguous", "func anotherCaller(){ persist(\"x\",\"y\") }\n", false},
		{"shadowed-call-does-not-create-ambiguity", "func anotherCaller(){ persist := func(a,b string){}; persist(\"x\",\"y\") }\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := adviceReferenceFinding(t)
			root := t.TempDir()
			for _, file := range s.Manifest.Files {
				p := filepath.Join(root, file.Path)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, file.Data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.addition != "" {
				if err := os.WriteFile(filepath.Join(root, "binding_control.go"), []byte("package contract\n"+tc.addition), 0600); err != nil {
					t.Fatal(err)
				}
			}
			session := &unifiedSession{q: Request{Path: root}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			f.Suggestion = `在 execute 中改为 persist(key,string(args["body"]))。`
			found := false
			for _, v := range sourceRepairFieldFailures242(session.source, f, "") {
				found = found || v.Check == adviceReferenceCode
			}
			if found != tc.bad {
				t.Fatalf("found=%v want=%v", found, tc.bad)
			}
		})
	}
}
func TestAdviceCallReferencesUnifiedGateAndRepair(t *testing.T) {
	for _, repair := range []bool{false, true} {
		name := "keep-unresolved"
		if repair {
			name = "repair-suggestion"
		}
		t.Run(name, func(t *testing.T) {
			_, f := adviceReferenceFinding(t)
			f.Suggestion = adviceBadReference
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				calls++
				if p == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
				} else {
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "源码中包级旧值影响当前字符串。"}
						if repair && calls >= 3 {
							good := adviceGoodReference
							d.Disposition = "revise"
							d.Patch = &ReviewPatch{Suggestion: &good}
						}
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
					}
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			store := Store{Root: t.TempDir()}
			r, err := runUnified(context.Background(), store, Request{Path: filepath.Join("testdata", "precondition-effect", "source"), Project: name, Mode: "audit", Model: qualityTestConfig()}, caller)
			if err != nil || r.Quality == nil || len(r.Findings) != 1 {
				t.Fatal(err)
			}
			if !strings.Contains(string(JSON(r.Quality)), adviceReferenceCode) || calls != 3 {
				t.Fatalf("missing gate/correction calls=%d execution=%s", calls, r.Quality.Execution)
			}
			if repair {
				if r.Quality.Execution != "COMPLETE" || r.Findings[0].Suggestion != adviceGoodReference {
					t.Fatalf("corrected advice not selected: %s", JSON(r.Quality))
				}
			} else if r.Quality.Execution != "PARTIAL" {
				t.Fatal("unsafe advice accepted")
			}
			loaded, _, err := store.Load(r.ID)
			if err != nil || loaded.Quality.SourceExecuted || loaded.Quality.Semantics != "UNREVIEWED" || loaded.Quality.FixVerification != "NOT_TESTED" || loaded.Gate != "REVIEW_REQUIRED" {
				t.Fatal("verification boundary", err)
			}
		})
	}
}
