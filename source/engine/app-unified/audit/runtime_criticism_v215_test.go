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
	"unicode/utf8"
)

func TestV215MissingDeploymentObservationCriticismIsNotAssertion(t *testing.T) {
	for _, text := range []string{
		"原 preconditions 中“沙箱禁止读取环境变量导致执行失败”缺乏部署观测支持，应改为仅描述源码环境值路径与所需 SDK 成功条件。",
		"原 preconditions 中“沙箱禁止读取环境变量导致执行失败”缺乏部署观测支持，应删除该未证实的沙箱失败假设。",
	} {
		t.Run(text, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			s.runtimePolarity215 = true
			if len(runtimeAssumptionWitnesses214(s, f, text)) != 0 {
				t.Fatal("actual paid quoted criticism falsely asserted")
			}
			s.runtimePolarity215 = false
			if len(runtimeAssumptionWitnesses214(s, f, text)) != 1 {
				t.Fatal("original214 false positive control disappeared")
			}
		})
	}
}

func TestV215CriticismPreservesAffirmativeAndNegatedOccurrences(t *testing.T) {
	claim := "沙箱禁止读取环境变量导致执行失败"
	for _, tc := range []struct {
		name, text string
		want       int
	}{
		{"direct", claim + "。", 1},
		{"Chinese evidence criticism", "原文“" + claim + "”缺乏部署观测支持。", 0},
		{"ASCII quote", `原文 "` + claim + `" 缺少运行时证据。`, 0},
		{"earlier closed ASCII pair", `描述"other"。原文 "` + claim + `"没有部署证据。`, 0},
		{"backtick quote", "原文 `" + claim + "`缺乏源码依据。", 0},
		{"single ASCII quote", "原文 '" + claim + "'缺乏部署观测支持。", 0},
		{"single Chinese quote", "原文‘" + claim + "’缺少运行时证据。", 0},
		{"mismatched quote remains unresolved", "原文‘" + claim + "”缺乏部署观测支持。", 1},
		{"unquoted", claim + "缺乏部署观测支持。", 0},
		{"unquoted negated criticism", "不是" + claim + "缺乏部署观测支持。", 1},
		{"affirmative evidence claim", "“" + claim + "”已有部署观测支持。", 1},
		{"negated quoted criticism", "不能说“" + claim + "”缺乏部署观测支持。", 1},
		{"not criticism", "并非“" + claim + "”缺乏部署观测支持。", 1},
		{"double negative criticism", "并非不能说“" + claim + "”缺乏部署观测支持。", 0},
		{"triple negative criticism", "并非不是不能说“" + claim + "”缺乏部署观测支持。", 1},
		{"comma bounds previous negation", "不能说已有足够证据，原文“" + claim + "”缺乏部署观测支持。", 0},
		{"mixed explicit assertion", "“" + claim + "”缺乏部署观测支持；但" + claim + "。", 1},
		{"other quote does not cover claim", "“其他文字”提示" + claim + "，随后另有引文“缺乏部署观测支持”。", 1},
		{"too distant closing delimiter", "“" + claim + strings.Repeat("x", 513) + "”缺乏部署观测支持。", 1},
		{"too distant opening delimiter", "“" + strings.Repeat("x", 513) + claim + "”缺乏部署观测支持。", 1},
		{"qualified conclusion", "“" + claim + "”的结论没有部署证据。", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			s.runtimePolarity215 = true
			w := runtimeAssumptionWitnesses214(s, f, tc.text)
			if len(w) != tc.want {
				t.Fatalf("finite criticism scope got%d want%d", len(w), tc.want)
			}
			for _, v := range w {
				if v.Policy != RuntimeSourcePolicy215 || v.SourceDigest != s.Digest || v.Quote != tc.text[v.Start:v.End] {
					t.Fatal("source/policy/byte binding changed")
				}
			}
		})
	}
	for _, prefix := range []string{"上下文；不能说", "上下文，不能说", "上下文。不能说"} {
		if got := afterBoundary215(prefix, "。；，"); got != "不能说" || !utf8.ValidString(got) {
			t.Fatal("Unicode delimiter split inside a rune")
		}
	}
}

func TestV215UnifiedEntryCorrectsCriticismWhilePrivate214KeepsPartial(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			s, f := runtimeSnapshot214(t, true)
			dir := t.TempDir()
			for _, file := range s.Manifest.Files {
				if e := AtomicWrite(filepath.Join(dir, file.Path), file.Data); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			bad := "环境字符串不同，或沙箱禁止读取环境变量导致执行失败；PutState返回nil错误。"
			good := "环境读取的字符串不同，PutState返回nil错误。"
			basis := "原 preconditions 中“沙箱禁止读取环境变量导致执行失败”缺乏部署观测支持，应删除该未证实的假设。"
			caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				calls++
				if p == discoveryContract {
					output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: "环境字符串拼接到raw，进入写入候选与响应。", Preconditions: bad, Suggestion: "直接返回raw，保留原SDK写入错误检查与失败拒绝。"}}
				} else {
					for _, item := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
						d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "accept", Basis: "该环境值进入写入候选与响应，保留SDK错误处理。"}
						if strings.Contains(p, reviewRepairContract) {
							d.Disposition = "revise"
							d.Basis = basis
							d.Patch = &ReviewPatch{Preconditions: &good}
						}
						output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
					}
				}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "criticism-scope215", Mode: "audit", Model: qualityTestConfig(), LegacyRuntimePolarityForEvaluation: legacy}, caller)
			want := "COMPLETE"
			if legacy {
				want = "PARTIAL"
			}
			if e != nil || calls != 3 || r.Quality.Execution != want || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("default/legacy scope or bounded-approval boundary failed", e, calls, r.Quality.Execution)
			}
			if len(r.Findings) != 1 || (!legacy && r.Findings[0].Preconditions != good) {
				t.Fatal("valid original field not corrected")
			}
		})
	}
}

func TestV215ConcurrentPureCriticismScope(t *testing.T) {
	s := Snapshot{runtimePolarity215: true}
	text := "原文“沙箱禁止读取环境变量导致执行失败”缺乏部署观测支持。"
	m := sandboxFailure214.FindStringIndex(text)
	if m == nil {
		t.Fatal("fixture")
	}
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := 0; j < 100; j++ {
				if runtimeTextAssertedForSource215(s, text, m[0], m[1]) {
					t.Error("concurrent criticism changed")
				}
			}
		}()
	}
	group.Wait()
}

func BenchmarkV215RuntimeCriticismClassifier(b *testing.B) {
	text := "原 preconditions 中“沙箱禁止读取环境变量导致执行失败”缺乏部署观测支持，应删除该未证实的假设。"
	m := sandboxFailure214.FindStringIndex(text)
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprint(enabled), func(b *testing.B) {
			s := Snapshot{runtimePolarity215: enabled}
			if runtimeTextAssertedForSource215(s, text, m[0], m[1]) == enabled {
				b.Fatal("classifier benchmark behavior")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				runtimeTextAssertedForSource215(s, text, m[0], m[1])
			}
		})
	}
}
func TestV215ExactFourRecordedCorrectionTextsLocalFieldComparison(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen214 repair inputs required")
	}
	folder := filepath.Join(root, "outputs/quality-v2.1.4-seeded-repair")
	seen, oldFailures, newFailures := 0, 0, 0
	for round := 1; round <= 2; round++ {
		path := filepath.Join(folder, fmt.Sprintf("round-%d/checkpoint/attempt/results.json", round))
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
			t.Fatal("recorded input")
		}
		for _, task := range value.Tasks {
			if task.ID == "memory-control" {
				continue
			}
			source := filepath.Join(root, filepath.FromSlash(task.Binding.Path))
			for n, h := range task.Binding.Files {
				b, e := os.ReadFile(filepath.Join(source, n))
				if e != nil || Hash(b) != h {
					t.Fatal("source pin")
				}
			}
			s, e := SnapshotDir(source)
			if e != nil {
				t.Fatal(e)
			}
			s.runtimeAssertions214 = true
			var repaired ReviewOutput
			if len(task.Report.Quality.Calls) != 3 || json.Unmarshal([]byte(task.Report.Quality.Calls[2].RawOutput), &repaired) != nil || len(repaired.Decisions) != 1 {
				t.Fatal("raw correction input")
			}
			original := task.Report.Quality.Candidates[0].Draft
			d := repaired.Decisions[0]
			f := patchFinding(original, d.Patch)
			s.runtimePolarity215 = false
			before := runtimeAssumptionWitnesses214(s, f, d.Basis)
			s.runtimePolarity215 = true
			after := runtimeAssumptionWitnesses214(s, f, d.Basis)
			want := 0
			if task.ID == "sandbox-bad" {
				want = 1
			}
			if len(before) != want || len(after) != 0 {
				t.Fatal("recorded field comparison failed", task.ID, len(before), len(after))
			}
			oldFailures += len(before)
			newFailures += len(after)
			seen++
		}
		again, e := os.ReadFile(path)
		if e != nil || Hash(again) != pin {
			t.Fatal("original paid reports changed")
		}
	}
	if seen != 4 || oldFailures != 2 || newFailures != 0 {
		t.Fatal("wrong fixed-field comparison scope", seen, oldFailures, newFailures)
	}
}
