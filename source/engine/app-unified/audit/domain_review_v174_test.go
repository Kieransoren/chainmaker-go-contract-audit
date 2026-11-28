package audit

import (
	"context"
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

func TestStringValueAnalysisBoundsAdversarialExpansion(t *testing.T) {
	id := &ast.Ident{Name: "x", Obj: &ast.Object{Kind: ast.Var, Name: "x"}}
	env := map[*ast.Object]stringAffine{id.Obj: {prefix: "x"}}
	expr := &ast.BinaryExpr{X: id, Op: token.ADD, Y: id}
	stopped := false
	for i := 0; i < 64; i++ {
		v, ok := affineString(expr, env)
		if !ok {
			stopped = true
			break
		}
		env[id.Obj] = v
	}
	if !stopped {
		t.Fatal("untrusted constant concatenation was not bounded")
	}
}

func TestInitialFieldPlanIsSentOnTheFirstReviewOnlyWhenEnabled(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		source := decisionFixture(t, checkedReadBody, false, "")
		proof := buildDecisionProofs(source).constraints[0]
		f := Finding{Category: "CM-G04", Evidence: proof.Operation, Reason: "写入错误被丢弃，仅当随后 GetState 成功时可返回 sdk.Success。", Preconditions: "PutState 返回错误。", Suggestion: "检查写入错误并保留读取错误处理。"}
		s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig(), DisableInitialFieldPlanForEvaluation: disabled}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
		calls := 0
		s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
			calls++
			items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
			plan, present := items[0]["repair_field_plan"]
			if present == disabled || strings.Contains(p, repairFieldContract) == disabled {
				t.Fatal("initial field contract mismatch", disabled, present)
			}
			if present {
				fields := plan.(RepairFieldPlan).RequiredPatchFields
				if len(fields) != 1 || fields[0] != "preconditions" {
					t.Fatal(plan)
				}
			}
			pre := "PutState 失败且随后的 GetState 成功。"
			out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: items[0]["candidate_id"].(string), Disposition: "revise", Basis: "写入失败可能被掩盖，但后续 GetState 必须成功。", Patch: &ReviewPatch{Preconditions: &pre}}}
			return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
		}
		if err := reviewStage(context.Background(), s); err != nil || calls != 1 || s.partial || s.r.Quality.Candidates[0].Disposition != "revise" || (len(s.r.Quality.InitialFieldPlans) > 0) == disabled {
			t.Fatal(disabled, err, calls, s.r.Quality)
		}
	}
}

const emptyPriorBody = `var cache string
func record(raw string)protogo.Response{prior:=cache;cache=raw;value:=prior+":"+raw;if e:=save(value);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(value))}`

func TestEmptyPriorValueProofAndOriginalFieldPlan(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	cs := buildDecisionProofs(s).constraints
	if len(cs) != 1 || cs[0].ZeroValue == nil || cs[0].ZeroValue.Prefix != ":" || cs[0].ZeroValue.Expression != `":"+raw` {
		t.Fatal(cs)
	}
	c := cs[0]
	if c.SourceDigest != s.Digest || ValidateEvidence(s, c.Evidence) != nil || ValidateEvidence(s, c.Operation) != nil || len(c.ZeroValue.Globals) != 1 {
		t.Fatal(c)
	}
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: "旧缓存参与持久化值。", Preconditions: "若为首次调用则 prior 为空串，不体现该缺陷。", Suggestion: "使用当前输入并传播状态写入错误。"}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
		t.Fatal(plan)
	}
	d := ReviewDecision{ID: "candidate-0001", Disposition: "accept", Basis: "首次调用不触发该偏差。"}
	u, err := applyReview(s, []CandidateRecord{{ID: d.ID, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || u[0].Disposition != "unresolved" || !strings.Contains(strings.Join(u[0].Checks, ","), "EMPTY_GLOBAL_VALUE_EXPLANATION_REQUIRED") {
		t.Fatal(err, u)
	}
	f.Preconditions = `首次调用不体现历史依赖，但计算值仍为 ":"+raw，并不等于原输入。`
	if failures := emptyValueFieldFailures(s, f, ""); len(failures) != 0 {
		t.Fatal(failures)
	}
	s.legacyDomainReview = true
	if len(buildDecisionProofs(s).constraints) != 0 || len(emptyValueFieldFailures(s, f, d.Basis)) != 0 {
		t.Fatal("legacy domain policy changed")
	}
}

func TestEmptyValueProofRejectsUnsupportedPaths(t *testing.T) {
	for name, body := range map[string]string{
		"safe-overwrite":       strings.Replace(emptyPriorBody, "prior:=cache;cache=raw;value:=prior+\":\"+raw", "cache=raw;value:=cache", 1),
		"local-shadow":         strings.Replace(emptyPriorBody, "prior:=cache", "cache:=\"\";prior:=cache", 1),
		"unknown-read":         strings.Replace(emptyPriorBody, "prior:=cache", "prior:=unknown()", 1),
		"conditional":          strings.Replace(emptyPriorBody, "prior:=cache", "if raw==\"\"{return cm.Error(\"empty\")};prior:=cache", 1),
		"different-payload":    strings.Replace(emptyPriorBody, "[]byte(value)", "[]byte(raw)", 1),
		"double-input":         strings.Replace(emptyPriorBody, "prior+\":\"+raw", "prior+raw+raw", 1),
		"unchecked-write":      strings.Replace(emptyPriorBody, "if e:=save(value);e!=nil{return cm.Error(e.Error())}", "_ = save(value)", 1),
		"nonempty-initializer": strings.Replace(emptyPriorBody, "var cache string", "var cache string=\"prefix\"", 1),
		"direct-prefix-only":   strings.Replace(emptyPriorBody, "prior+\":\"+raw", "\":\"+raw", 1),
	} {
		t.Run(name, func(t *testing.T) {
			s := decisionFixture(t, body, false, "")
			for _, c := range buildDecisionProofs(s).constraints {
				if c.ZeroValue != nil {
					t.Fatal(c)
				}
			}
		})
	}
	s := decisionFixture(t, emptyPriorBody, false, "v2.3.3")
	if len(buildDecisionProofs(s).constraints) != 0 {
		t.Fatal("unverified SDK proof")
	}
}

func TestSDKPackageScopeAndQuotedCorrection(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	ref := sdkReference(s)
	for _, text := range []string{"sdk.Log(\"x\")", "cm.Debugf(\"x\")", "sdk.DoesNotExist(x)", "“sdk.Log”不是包级函数；随后使用 sdk.Log(x)。"} {
		checks := sdkTextChecks(s, text, ref)
		if len(checks) == 0 {
			t.Fatal("invalid selector accepted", text)
		}
		if _, ok := reviewRepairFeedback(checks[0]); !ok {
			t.Fatal("not repairable", checks)
		}
	}
	for _, text := range []string{"sdk.Instance.Log(\"x\")", "cm.Instance.Debugf(\"%s\",x)", "sdk.Success([]byte(x));cm.Error(\"x\")", "sdk.SDKInterface、sdk.OK、sdk.Instance", "“sdk.Log”不是包级函数，应使用 sdk.Instance.Log。", "other.Log(x)"} {
		if checks := sdkTextChecks(s, text, ref); len(checks) != 0 {
			t.Fatal(text, checks)
		}
	}
	f := Finding{Suggestion: "可用 cm.Log 输出本地诊断。"}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "suggestion" {
		t.Fatal(plan)
	}
	unknown := decisionFixture(t, emptyPriorBody, false, "v2.3.3")
	checks := sdkTextChecks(unknown, "cm.Log(x)", sdkReference(unknown))
	if len(checks) != 1 || checks[0] != "SDK_PACKAGE_SYMBOL_NOT_VERSION_VERIFIED:Log" {
		t.Fatal(checks)
	}
	s.legacyDomainReview = true
	if len(sdkTextChecks(s, "sdk.Log(x)", ref)) != 0 {
		t.Fatal("legacy namespace changed")
	}
}
