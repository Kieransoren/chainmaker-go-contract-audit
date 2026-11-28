package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const adviceDeletionCode = "SOURCE_ADVICE_DELETED_GLOBAL_REFERENCES_UNRESOLVED"
const adviceBadDeletion = `decorate 应直接返回 body（或删除 decorate 调用）。删除 shard 变量；保留 storage.go 中 PutState 错误检查和失败返回。`

func checkAdviceDeletion(t *testing.T, s Snapshot, f Finding, want bool) {
	t.Helper()
	found := false
	for _, v := range sourceRepairFieldFailures242(s, f, "") {
		found = found || v.Check == adviceDeletionCode
	}
	if found != want {
		t.Fatalf("found=%v want=%v suggestion=%s", found, want, f.Suggestion)
	}
	if !want {
		return
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{ID: "candidate-0001", Draft: f, Basis: "源代码引用检查。"})
	var m map[string]json.RawMessage
	if json.Unmarshal(JSON(plan), &m) != nil {
		t.Fatal("plan")
	}
	var witnesses []struct {
		Source      string   `json:"source_digest"`
		Start       int      `json:"start_byte"`
		End         int      `json:"end_byte"`
		Quote       string   `json:"quote"`
		Symbol      string   `json:"symbol"`
		Declaration Evidence `json:"declaration"`
		References  []struct {
			Function  string   `json:"function"`
			Reference Evidence `json:"reference"`
		} `json:"existing_references"`
		Missing []string `json:"unaddressed_function_bodies"`
	}
	if json.Unmarshal(m["host_advice_deleted_global_references"], &witnesses) != nil || len(witnesses) == 0 {
		t.Fatal("no source cleanup evidence")
	}
	for _, w := range witnesses {
		if w.Source != s.Digest || w.Start < 0 || w.End > len(f.Suggestion) || f.Suggestion[w.Start:w.End] != w.Quote || w.Symbol != "shard" || ValidateEvidence(s, w.Declaration) != nil || len(w.References) == 0 || len(w.Missing) == 0 {
			t.Fatal("witness binding")
		}
		for _, r := range w.References {
			if ValidateEvidence(s, r.Reference) != nil {
				t.Fatal("reference binding")
			}
		}
	}
}
func TestAdviceDeletedGlobalsConditions(t *testing.T) {
	s, f := adviceReferenceFinding(t)
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"call-only", `删除 decorate 调用。删除 shard 变量。`, true},
		{"variable-only", `移除包级变量 shard。`, true},
		{"primary-good-alternative-incomplete", adviceBadDeletion, true},
		{"primary-good-alternative-correct-call", `decorate 应直接返回 body（或移除 decorate 调用，execute 中改为 persist(string(args["key"]),string(args["body"]))）。删除 shard。`, true},
		{"body-rewrite", adviceGoodReference, false},
		{"body-rewrite-still-reads-global", `decorate 函数体改为 return shard.last。删除 shard。`, true},
		{"nested-return-still-reads-global", `decorate 函数体改为 return string(shard.last)。删除 shard。`, true},
		{"literal-is-not-global-reference", `decorate 函数体改为 return "shard"。删除 shard。`, false},
		{"bound-internal-cleanup", `删除包级 shard 及 decorate 中的历史读写。`, false},
		{"negated-internal-cleanup", `不要删除包级 shard 及 decorate 中的历史读写。删除 shard。`, true},
		{"body-and-call-removed", `删除 decorate 函数及其调用。删除 shard。`, false},
		{"common-cleanup", `decorate 应直接返回 body（或删除 decorate 调用）。两种改法都将 decorate 函数体替换为 return body。删除 shard。`, false},
		{"branch-cleanup", `decorate 应直接返回 body（或删除 decorate 调用并删除 decorate 函数）。删除 shard。`, false},
		{"no-deletion", `decorate 应直接返回 body。`, false},
		{"negated-deletion", `不要删除 shard 变量。`, false},
		{"quoted-deletion", `“删除 shard 变量”缺乏源码依据。`, false},
		{"different-global", `删除 absent 变量。`, false},
		{"field-only", `删除 shard.last。`, false},
		{"function-call-not-body", `删除 decorate 函数调用。删除 shard。`, true},
		{"negative-body-edit", `不要将 decorate 函数体改为 return body。删除 shard。`, true},
		{"negative-body-edit-ba", `不得把 decorate 函数体改为 return body。删除 shard。`, true},
		{"quote-body-edit", `“decorate 应直接返回 body”缺乏源码依据。删除 shard。`, true},
		{"negated-alternative", `decorate 应直接返回 body（或不要删除 decorate 调用）。删除 shard。`, false},
	} {
		t.Run(tc.name, func(t *testing.T) { f.Suggestion = tc.text; checkAdviceDeletion(t, s, f, tc.bad) })
	}
}
func TestAdviceDeletedGlobalsRecorded(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "advice-deletion", "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var items []struct {
		Block      string `json:"block"`
		Suggestion string `json:"suggestion"`
		SHA        string `json:"suggestion_sha256"`
	}
	if json.Unmarshal(raw, &items) != nil || len(items) != 3 {
		t.Fatal("provenance")
	}
	s, f := adviceReferenceFinding(t)
	for _, v := range items {
		t.Run(v.Block, func(t *testing.T) {
			if Hash([]byte(v.Suggestion)) != v.SHA {
				t.Fatal("recorded text changed")
			}
			f.Suggestion = v.Suggestion
			checkAdviceDeletion(t, s, f, true)
		})
	}
}
func TestAdviceDeletedGlobalsSourceBindings(t *testing.T) {
	for _, tc := range []struct {
		name, addition, extra string
		bad                   bool
	}{
		{"second-real-reference", `func extra()string{return shard.last}`, "", true},
		{"second-reference-addressed", `func extra()string{return shard.last}`, "删除 extra 函数。", false},
		{"local-shadow", `func extra()string{shard:=memoCell{};return shard.last}`, "", false},
		{"field-same-spelling", `func extra()string{x:=struct{shard string}{};return x.shard}`, "", false},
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
			if err := os.WriteFile(filepath.Join(root, "extra.go"), []byte("package contract\n"+tc.addition+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			session := &unifiedSession{q: Request{Path: root}, r: Report{Quality: &QualityReport{}}}
			if err := snapshotStage(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			f.Suggestion = adviceGoodReference + tc.extra
			checkAdviceDeletion(t, session.source, f, tc.bad)
		})
	}
}
func TestAdviceDeletedGlobalsUnifiedGateAndRepair(t *testing.T) {
	for _, repair := range []bool{false, true} {
		name := "keep-unresolved"
		if repair {
			name = "repair-bodies"
		}
		t.Run(name, func(t *testing.T) {
			_, f := adviceReferenceFinding(t)
			f.Suggestion = adviceBadDeletion
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				calls++
				if p == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: f.Reason, Preconditions: f.Preconditions, Suggestion: f.Suggestion}}
				} else {
					if !strings.Contains(string(JSON(input)), "host_advice_deleted_global_references") {
						t.Fatal("missing source cleanup packet in model input")
					}
					for _, v := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						d := ReviewDecision{ID: v["candidate_id"].(string), Disposition: "accept", Basis: "包级旧值影响当前字符串。"}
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
			if calls != 3 || !strings.Contains(string(JSON(r.Quality)), adviceDeletionCode) {
				t.Fatalf("gate absent calls=%d", calls)
			}
			if repair {
				if r.Quality.Execution != "COMPLETE" || r.Findings[0].Suggestion != adviceGoodReference {
					t.Fatalf("repair not applied %s", JSON(r.Quality))
				}
			} else if r.Quality.Execution != "PARTIAL" {
				t.Fatal("unresolved alternative accepted")
			}
			loaded, _, err := store.Load(r.ID)
			if err != nil || loaded.Quality.SourceExecuted || loaded.Quality.FixVerification != "NOT_TESTED" || loaded.Quality.Semantics != "UNREVIEWED" || loaded.Gate != "REVIEW_REQUIRED" {
				t.Fatal("verification boundary", err)
			}
		})
	}
}
