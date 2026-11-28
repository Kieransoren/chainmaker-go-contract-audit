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
)

func runtimeSnapshot214(t *testing.T, environment bool) (Snapshot, Finding) {
	t.Helper()
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var history=map[string]string{}
func materialize(raw string)string{previous:=history["record"];history["record"]=raw;return raw+previous}
` + caller211
	category := "CM-G03"
	quote := `previous:=history["record"]`
	if environment {
		source = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";env "os")
func materialize(raw string)string{return env.Getenv("ZONE")+raw}
` + caller211
		category = "CM-G02"
		quote = `env.Getenv("ZONE")`
	}
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	s.runtimeAssertions214 = true
	return s, flowFinding211(t, s, "main.go", quote, category)
}

func TestV214RuntimeWitnessBindingsAndUnknownSources(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env       bool
		transform func(string) string
		known     bool
	}{
		{"canonical map", false, func(v string) string { return v }, true},
		{"renamed map", false, func(v string) string { return strings.ReplaceAll(v, "history", "archive") }, true},
		{"local map shadow", false, func(v string) string {
			return strings.Replace(v, `previous:=history["record"]`, `history:=map[string]string{};previous:=history["record"]`, 1)
		}, false},
		{"unbound slice", false, func(v string) string {
			return strings.ReplaceAll(strings.ReplaceAll(v, `map[string]string{}`, `[]string{"value"}`), `["record"]`, `[0]`)
		}, false},
		{"canonical os alias", true, func(v string) string { return v }, true},
		{"renamed os alias", true, func(v string) string {
			return strings.ReplaceAll(strings.ReplaceAll(v, `env "os"`, `platform "os"`), "env.", "platform.")
		}, true},
		{"noncanonical import", true, func(v string) string { return strings.ReplaceAll(v, `"os"`, `"example.test/os"`) }, false},
		{"local os shadow", true, func(v string) string {
			return strings.Replace(v, `return env.Getenv`, `env:=struct{Getenv func(string)string}{nil};return env.Getenv`, 1)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _ := runtimeSnapshot214(t, tc.env)
			text := tc.transform(string(base.Manifest.Files[0].Data))
			s := flowSnapshot211(t, map[string]string{"main.go": text})
			s.runtimeAssertions214 = true
			quote := "func materialize"
			f := flowFinding211(t, s, "main.go", quote, "CM-G03")
			f.Reason = "包级内存不随交易回滚。"
			if tc.env {
				f.Category = "CM-G02"
				f.Reason = "沙箱禁止读取环境变量导致执行失败。"
			}
			w := runtimeAssumptionWitnesses214(s, f, "")
			if (len(w) == 1) != tc.known {
				t.Fatalf("binding known=%t got%d", tc.known, len(w))
			}
			if len(w) > 0 {
				if w[0].SourceDigest != s.Digest || w[0].BusinessPolicyDigest != Hash(JSON(s.Policy)) || w[0].Actor != "HOST_SOURCE_SCOPE_REVIEWER" {
					t.Fatal("source/policy/actor missing")
				}
				for _, e := range w[0].SourceReferences {
					if ValidateEvidence(s, e) != nil {
						t.Fatal("bad source reference")
					}
				}
				raw := s.Manifest.Files[0].Data
				s.Manifest.Files[0].Data = append([]byte(nil), raw...)
				s.Manifest.Files[0].Data[len(raw)-2] = ' '
				if len(runtimeAssumptionWitnesses214(s, f, "")) != 0 {
					t.Fatal("tampered source reused witnesses")
				}
			}
		})
	}
}

func TestV214OneOriginalFieldCorrectionWithTypedRuntimeFeedback(t *testing.T) {
	for _, env := range []bool{false, true} {
		name := "map"
		if env {
			name = "environment"
		}
		t.Run(name, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, env)
			f.Reason = "包级内存不随交易回滚。"
			f.Preconditions = "同一实例先前调用内容不同，PutState返回nil错误。"
			f.Suggestion = "将materialize改为直接返回raw，保留既有SDK写入错误检查与拒绝。"
			goodReason := "源码在本次history覆盖之前读取previous，raw与previous拼接到写入候选和响应；是否跨交易存活或如何回滚需另行验证部署。"
			goodPreconditions := "Getter读取的环境字符串不同，且本次PutState返回nil错误。"
			if env {
				f.Reason = "外部环境字符串被拼接到raw并作为写入候选与响应。"
				f.Preconditions = "环境值不同，或沙箱禁止读取环境变量导致执行失败；PutState返回nil错误。"
			}
			session, original, first, checked := correctionSession213(t, s, f)
			before := string(JSON(checked))
			calls := 0
			session.caller = func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
				calls++
				encoded := string(JSON(input))
				if !strings.Contains(p, reviewRepairContract) || !strings.Contains(encoded, "host_unproved_runtime_assumptions") {
					t.Fatal("runtime witness missing from actual correction")
				}
				patch := &ReviewPatch{Reason: &goodReason}
				if env {
					patch = &ReviewPatch{Preconditions: &goodPreconditions}
				}
				output.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "one", Disposition: "revise", Basis: "保留源码值流与SDK成功条件；不从源码推断部署回滚、存活期或沙箱失败。", Patch: patch}}
				return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
			}
			next, e := session.repairReview(context.Background(), original, first, checked, nil)
			if e != nil || calls != 1 || len(next[0].Checks) != 0 || string(JSON(checked)) != before || next[0].Draft.Reason != f.Reason {
				t.Fatal("runtime correction failed/became destructive", e, calls)
			}
			session.repairReview(context.Background(), original, first, checked, nil)
			if calls != 1 || session.r.Quality.Semantics != "UNREVIEWED" || session.r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatal("repair/approval boundary lost")
			}
		})
	}
}

func TestV214ConcurrentRuntimeWitnessesDoNotLeakMutableReferences(t *testing.T) {
	s, f := runtimeSnapshot214(t, false)
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	f.Reason = "包级内存不随交易回滚。"
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 20; j++ {
				w := runtimeAssumptionWitnesses214(s, f, "")
				if len(w) != 1 || len(w[0].SourceReferences) == 0 {
					t.Error("concurrent binding missing")
					return
				}
				w[0].SourceReferences[0].Quote = "mutated returned copy"
			}
		}()
	}
	workers.Wait()
	w := runtimeAssumptionWitnesses214(s, f, "")
	if len(w) != 1 || w[0].SourceReferences[0].Quote == "mutated returned copy" {
		t.Fatal("returned witness poisoned cached source")
	}
}

func TestV214Actual96DeliveredFieldsBindOnlyTwoUnprovedRuntimeReports(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen212 inputs required")
	}
	folder := filepath.Join(root, "outputs/quality-v2.1.2-live-pair")
	var schedule []struct {
		Arm   string `json:"arm"`
		Round int    `json:"round"`
	}
	raw, e := os.ReadFile(filepath.Join(folder, "schedule.json"))
	if e != nil || json.Unmarshal(raw, &schedule) != nil {
		t.Fatal("schedule input missing")
	}
	var manifest []struct {
		ID    string            `json:"case_id"`
		Path  string            `json:"path"`
		Files map[string]string `json:"files"`
	}
	raw, e = os.ReadFile(filepath.Join(folder, "public-manifest.json"))
	if e != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("manifest input missing")
	}
	reports, fields, witnesses := 0, 0, 0
	for i, block := range schedule {
		path := filepath.Join(folder, fmt.Sprintf("block-%02d/checkpoint/attempt/results.json", i))
		raw, e = os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		pin := Hash(raw)
		var value struct {
			Tasks []struct {
				ID     string `json:"case_id"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("report input")
		}
		for _, task := range value.Tasks {
			source := ""
			for _, item := range manifest {
				if item.ID == task.ID {
					source = filepath.Join(root, filepath.FromSlash(item.Path))
					for n, h := range item.Files {
						b, e := os.ReadFile(filepath.Join(source, n))
						if e != nil || Hash(b) != h {
							t.Fatal("source pin")
						}
					}
				}
			}
			s, e := SnapshotDir(source)
			if e != nil {
				t.Fatal(e)
			}
			s.runtimeAssertions214 = true
			for _, f := range task.Report.Findings {
				fields++
				basis := ""
				for _, c := range task.Report.Quality.Candidates {
					if c.Draft.ID == f.ID {
						basis = c.Basis
					}
				}
				w := runtimeAssumptionWitnesses214(s, f, basis)
				want := 0
				if block.Arm == "candidate" && task.ID == "aaf7c9bb18ff" && block.Round == 2 {
					want = 2
				}
				if block.Arm == "candidate" && task.ID == "86125ead2486" && block.Round == 1 {
					want = 1
				}
				if len(w) != want {
					t.Fatalf("field control %s/%d/%s got%d want%d", block.Arm, block.Round, task.ID, len(w), want)
				}
				witnesses += len(w)
			}
			reports++
		}
		after, e := os.ReadFile(path)
		if e != nil || Hash(after) != pin {
			t.Fatal("original paid result changed")
		}
	}
	if reports != 96 || fields != 54 || witnesses != 3 {
		t.Fatal("wrong fixed control coverage", reports, fields, witnesses)
	}
}

func TestV214PreservesSixReviewed213CorrectionOutputs(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("frozen213 corrections required")
	}
	folder := filepath.Join(root, "outputs/quality-v2.1.3-seeded-repair")
	count := 0
	for round := 1; round <= 2; round++ {
		raw, e := os.ReadFile(filepath.Join(folder, fmt.Sprintf("round-%d/checkpoint/attempt/results.json", round)))
		if e != nil {
			t.Fatal("frozen corrected input missing", e)
		}
		var value struct {
			Tasks []struct {
				Binding struct {
					Path  string            `json:"source_path"`
					Files map[string]string `json:"files"`
				} `json:"seed_binding"`
				Report Report `json:"report"`
			} `json:"tasks"`
		}
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("corrected input JSON")
		}
		for _, task := range value.Tasks {
			path := filepath.Join(root, filepath.FromSlash(task.Binding.Path))
			for n, h := range task.Binding.Files {
				b, e := os.ReadFile(filepath.Join(path, n))
				if e != nil || Hash(b) != h {
					t.Fatal("corrected source changed")
				}
			}
			s, e := SnapshotDir(path)
			if e != nil {
				t.Fatal(e)
			}
			s.runtimeAssertions214 = true
			for _, f := range task.Report.Findings {
				basis := ""
				for _, c := range task.Report.Quality.Candidates {
					if c.Draft.ID == f.ID {
						basis = c.Basis
					}
				}
				if len(runtimeAssumptionWitnesses214(s, f, basis)) != 0 {
					t.Fatal("new runtime check regressed prior supported correction")
				}
			}
			count++
		}
	}
	if count != 6 {
		t.Fatal("wrong supported-correction control count", count)
	}
}

func BenchmarkV214RuntimeSourceGate(b *testing.B) {
	source := `package p
var history=map[string]string{}
func materialize(raw string)string{previous:=history["record"];history["record"]=raw;return raw+previous}
`
	dir := b.TempDir()
	if e := AtomicWrite(filepath.Join(dir, "main.go"), []byte(source)); e != nil {
		b.Fatal(e)
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		b.Fatal(e)
	}
	s.closedFlowAnalysis211 = buildClosedFlows211(s)
	at := strings.Index(source, "func materialize")
	line := strings.Count(source[:at], "\n") + 1
	finding := Finding{Category: "CM-G03", Evidence: Evidence{File: "main.go", Start: at, End: at + len("func materialize"), StartLine: line, EndLine: line, Quote: "func materialize"}}
	for _, tc := range []struct {
		name, text string
		enabled    bool
		count      int
	}{
		{"disabled_original213", "包级内存不随交易回滚。", false, 0},
		{"enabled_no_runtime_assertion", "previous在覆盖之前读取。", true, 0},
		{"enabled_bound_runtime_assertion", "包级内存不随交易回滚。", true, 1},
		{"enabled_explicit_hypothesis", "若包级内存不随交易回滚，另行验证该部署前提。", true, 0},
	} {
		b.Run(tc.name, func(b *testing.B) {
			local := s
			local.runtimeAssertions214 = tc.enabled
			f := finding
			f.Reason = tc.text
			if len(runtimeAssumptionWitnesses214(local, f, "")) != tc.count {
				b.Fatal("benchmark behavior wrong")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				runtimeAssumptionWitnesses214(local, f, "")
			}
		})
	}
}

func TestV214UnifiedEntryRuntimeChecksAndPrivateOriginal213Control(t *testing.T) {
	for _, env := range []bool{false, true} {
		for _, legacy := range []bool{false, true} {
			name := fmt.Sprintf("env%t-legacy%t", env, legacy)
			t.Run(name, func(t *testing.T) {
				s, f := runtimeSnapshot214(t, env)
				dir := t.TempDir()
				for _, file := range s.Manifest.Files {
					if e := AtomicWrite(filepath.Join(dir, file.Path), file.Data); e != nil {
						t.Fatal(e)
					}
				}
				calls := 0
				badReason := "包级内存不随交易回滚。"
				badPreconditions := "同一实例先前内容不同，PutState返回nil错误。"
				goodReason := "源码在history覆盖前读取previous，其值拼接到写入候选和响应；部署回滚和存活期需要另行验证。"
				goodPreconditions := "读取的环境字符串不同，且PutState返回nil错误。"
				if env {
					badReason = "环境字符串拼接到raw并到达写入候选与响应。"
					badPreconditions = "环境值不同，或沙箱禁止读取环境变量导致执行失败；PutState返回nil错误。"
				}
				caller := func(_ context.Context, _ ModelConfig, p string, input, output interface{}) (Usage, error) {
					calls++
					if p == discoveryContract {
						output.(*ModelOutput).Findings = []ModelFinding{{Category: f.Category, Evidence: f.Evidence, Reason: badReason, Preconditions: badPreconditions, Suggestion: "将materialize改为直接返回raw，保留既有SDK写入错误检查与拒绝逻辑。"}}
					} else {
						for _, item := range input.(map[string]interface{})["candidates"].([]map[string]interface{}) {
							d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "accept", Basis: "保留源码值流风险和SDK错误检查，不推断部署回滚或沙箱失败。"}
							if strings.Contains(p, reviewRepairContract) {
								if !strings.Contains(string(JSON(input)), "host_unproved_runtime_assumptions") {
									t.Fatal("entry correction omitted typed runtime witness")
								}
								d.Disposition = "revise"
								d.Patch = &ReviewPatch{Reason: &goodReason}
								if env {
									d.Patch = &ReviewPatch{Preconditions: &goodPreconditions}
								}
							}
							output.(*ReviewOutput).Decisions = append(output.(*ReviewOutput).Decisions, d)
						}
					}
					return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
				}
				r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: name, Mode: "audit", Model: qualityTestConfig(), LegacyRuntimeAssertionsForEvaluation: legacy}, caller)
				want := 3
				if legacy {
					want = 2
				}
				// The map declaration rule and the narrower model read anchor are
				// separate candidates; keep both source positions through correction.
				wantFindings := 1
				if !env {
					wantFindings = 2
				}
				if e != nil || calls != want || r.Quality.Execution != "COMPLETE" || len(r.Findings) != wantFindings || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
					checks := map[string][]string{}
					for _, c := range r.Quality.Candidates {
						checks[c.ID] = c.Checks
					}
					t.Fatal("entry/check/legacy/approval boundary failed", e, calls, want, r.Quality.Execution, len(r.Findings), checks)
				}
				for _, finding := range r.Findings {
					if finding.Category != f.Category {
						t.Fatal("runtime repair changed risk category")
					}
				}
				if !legacy && (r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1) {
					t.Fatal("default entry failed to correct")
				}
			})
		}
	}
}
func TestV214OriginalRuntimeAssertionsRequireSourceScopeRepair(t *testing.T) {
	for _, tc := range []struct {
		name               string
		env                bool
		field, text, check string
	}{
		{"map reason", false, "reason", "包级内存不随交易回滚，会保留历史值。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN"},
		{"map basis", false, "basis", "包级 map 不随事务回滚，因此存在跨交易影响。", "SOURCE_MEMORY_ROLLBACK_UNPROVEN"},
		{"environment precondition", true, "preconditions", "环境取值不同，或沙箱禁止读取环境变量导致执行失败；PutState成功。", "SOURCE_ENV_SANDBOX_FAILURE_UNPROVEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := runtimeSnapshot214(t, tc.env)
			basis := ""
			switch tc.field {
			case "reason":
				f.Reason = tc.text
			case "preconditions":
				f.Preconditions = tc.text
			case "basis":
				basis = tc.text
			}
			found := false
			for _, failure := range reviewBoundFieldFailures(s, f, basis) {
				found = found || failure.Field == tc.field && failure.Check == tc.check
			}
			if !found {
				t.Fatal("unproved runtime assertion escaped original-field review", tc.check)
			}
		})
	}
}
func TestV214RuntimeScopePreservesHypothesesAndCriticism(t *testing.T) {
	for _, text := range []string{
		"不能证明包级内存不随交易回滚。", "不能断言包级内存不随交易回滚。", "不要依赖包级内存不随交易回滚。", "假设包级内存不随交易回滚，另行验证该部署前提。", "若包级内存不随交易回滚，历史可能持续；此条件未执行验证。", "“包级内存不随交易回滚”的说法未被源码证明。", "包级内存不随交易回滚未被源码证明。", "源码不足以证明包级内存不随交易回滚。", "不应把包级内存不随交易回滚当作既定事实。",
		"若沙箱禁止读取环境变量导致执行失败，需另行验证部署限制。", "不能断言沙箱禁止读取环境变量导致执行失败。", "“沙箱禁止读取环境变量导致执行失败”的结论不成立。", "SDK错误不证明已回滚，也不证明内存存活期。",
		"日志字符串为“包级内存不随交易回滚”，仅描述输出数据。", `log.Print("包级内存不随交易回滚")仅用于输出示例。`, "不是包级内存不随交易回滚，而是源码未证明其部署语义。",
	} {
		t.Run(text, func(t *testing.T) {
			env := strings.Contains(text, "沙箱")
			s, f := runtimeSnapshot214(t, env)
			f.Reason = text
			for _, failure := range reviewBoundFieldFailures(s, f, "") {
				if strings.HasPrefix(failure.Check, "SOURCE_MEMORY_ROLLBACK_") || strings.HasPrefix(failure.Check, "SOURCE_ENV_SANDBOX_") {
					t.Fatal("conditional/critical text falsely asserted", failure)
				}
			}
		})
	}
}
