package audit

import (
	"context"
	"fmt"
	"go/ast"
	"strings"
	"testing"
)

func TestEmptyValueDependencyJoinExcludesUnusedGlobalsAndParameters(t *testing.T) {
	body := `var ignored string
var cache string
func transparent(value,unused string)error{return cm.Instance.PutState("vault","value",value)}
func record(raw string)protogo.Response{prior:=cache;cache=raw;value:=prior+":"+raw;if err:=transparent(value,ignored);err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(value))}`
	s := decisionFixture(t, body, false, "")
	cs := buildDecisionProofs(s).constraints
	if len(cs) != 1 || len(cs[0].ZeroValue.Globals) != 1 || cs[0].ZeroValue.Globals[0].Quote != "cache" || len(cs[0].ZeroValue.EmptyAliases) != 1 || cs[0].ZeroValue.EmptyAliases[0] != "prior" {
		t.Fatal(cs)
	}
	u := decisionFunctions(s)["record"][0].unit
	ignored := u.tree.Scope.Objects["ignored"].Decl.(*ast.ValueSpec).Names[0]
	f := Finding{Category: "CM-G03", Evidence: u.evidence(ignored)}
	if len(decisionConstraints(s, f)) != 0 || len(writeErrorForwardFacts(s, f)) != 0 {
		t.Fatal("unrelated global joined to value/error proof")
	}
	f.Evidence = cs[0].ZeroValue.Globals[0]
	if flows := writeErrorForwardFacts(s, f); len(flows) != 1 || flows[0].Caller != "record" {
		t.Fatal("actual global-to-caller join missing", flows)
	}
}

func TestEmptyValueDependencyBudgetReturnsUnknown(t *testing.T) {
	declarations := []string{}
	terms := []string{}
	for i := 0; i < 65; i++ {
		name := fmt.Sprintf("g%d", i)
		declarations = append(declarations, "var "+name+" string")
		terms = append(terms, name)
	}
	body := strings.Join(declarations, "\n") + `\nfunc record(raw string)protogo.Response{value:=` + strings.Join(terms, "+") + `+":"+raw;if e:=save(value);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(value))}`
	body = strings.ReplaceAll(body, `\n`, "\n")
	s := decisionFixture(t, body, false, "")
	for _, c := range buildDecisionProofs(s).constraints {
		if c.ZeroValue != nil {
			t.Fatal("dependency budget silently enlarged", c)
		}
	}
}

func TestReviewBoundsAndEmptyValuePlanReachTheFirstWorkflowReview(t *testing.T) {
	source := decisionFixture(t, emptyPriorBody, false, "")
	proof := buildDecisionProofs(source).constraints[0]
	f := Finding{Category: "CM-G03", Evidence: proof.ZeroValue.Globals[0], Reason: "旧前值参与当前写入。", Preconditions: "进程被重复调用。", Suggestion: "按声明使用当前输入，保留写入错误传播。"}
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		flows := item["write_error_forwarding"].([]WriteErrorForwardFact)
		plan := item["repair_field_plan"].(RepairFieldPlan)
		if !strings.Contains(p, reviewBoundsContract) || len(flows) != 1 || flows[0].Caller != "record" || len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
			t.Fatal(item, p)
		}
		pre := `空前值时计算结果为 ":"+raw；前次raw非空时可产生历史前缀，需本次写入成功。`
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "save仅返回SDK写入错误，record检查后返回cm.Error；SDK并发模型未验证。", Patch: &ReviewPatch{Preconditions: &pre}}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if err := reviewStage(context.Background(), s); err != nil || calls != 1 || s.partial || s.r.Quality.Candidates[0].Disposition != "revise" || len(s.r.Quality.Candidates[0].WriteErrorForwarding) != 1 || len(s.r.Quality.InitialFieldPlans) != 1 {
		t.Fatal(err, calls, s.r.Quality)
	}
}

func TestRejectedListCannotSwallowLaterAffirmativeClaims(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	for _, text := range []string{
		"被拒绝的越界输入（如 256、346）不能构成绕过，但可以通过范围检查。",
		"被拒绝的越界输入（如 256、346）无法绕过，不过能够通过校验。",
		"被拒绝的越界输入（如 256、346）不构成绕过，但是可绕过检查。",
	} {
		t.Run(text, func(t *testing.T) {
			f.Reason = text
			if got := factualChecks(s, f); len(got) == 0 {
				t.Fatal("contradictory affirmative accepted", text)
			}
		})
	}
}

func TestReviewBoundsBindForwardingAndActualCallerCheck(t *testing.T) {
	s := decisionFixture(t, `func record(raw string)protogo.Response{if problem:=save(raw);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(raw))}`, false, "")
	index := buildReviewBounds(s)
	if len(index.forwards) != 1 {
		t.Fatal(index)
	}
	fact := index.forwards[0].fact
	if fact.Caller != "record" || fact.Helper != "save" || fact.Operation != "PutState" || fact.SourceDigest != s.Digest || ValidateEvidence(s, fact.HelperReturn) != nil || ValidateEvidence(s, fact.CallerCheck) != nil {
		t.Fatal(fact)
	}
	f := Finding{Category: "CM-G02", Evidence: index.forwards[0].caller}
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"save中已检查PutState错误并返回失败。", false},
		{"保留save中PutState的错误检查。", false},
		{"save仅return转发SDK错误，record检查并返回cm.Error。", true},
		{"“save中已检查PutState错误并返回失败”不准确；save仅转发错误，由record检查。", true},
		{"“save中已检查PutState错误并返回失败”不准确；仍须保留save中PutState的错误检查。", false},
	} {
		f.Suggestion = tc.text
		if got := reviewBoundFieldFailures(s, f, ""); (len(got) == 0) != tc.valid {
			t.Fatal(tc, got)
		}
	}
	s.legacyReviewBounds = true
	if len(writeErrorForwardFacts(s, f)) != 0 || len(reviewBoundFieldFailures(s, f, "")) != 0 {
		t.Fatal("legacy review changed")
	}
	unknown := decisionFixture(t, checkedCallerBody, false, "v2.3.3")
	if len(buildReviewBounds(unknown).forwards) != 0 {
		t.Fatal("unknown SDK assumed")
	}
}

func TestReviewBoundsDoNotInventSDKConcurrency(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	f := Finding{Category: "CM-G03"}
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"在合约SDK单线程顺序执行模型下不构成风险。", false},
		{"VM保证串行，因此不会交错。", false},
		{"在顺序调用假设下分析赋值，SDK并发模型未验证。", true},
		{"未验证SDK单线程。", true},
		{"SDK单线程未被验证。", true},
		{"假设SDK单线程，在该假设下分析调用。", true},
		{"“SDK单线程”没有证据；未验证SDK单线程，但SDK保证串行。", false},
	} {
		f.Reason = tc.text
		if got := reviewBoundFieldFailures(s, f, ""); (len(got) == 0) != tc.valid {
			t.Fatal(tc, got)
		}
	}
}

func TestEmptyValueCoverageDoesNotInferBusinessViolationOrNonemptyHistory(t *testing.T) {
	s := decisionFixture(t, emptyPriorBody, false, "")
	c := buildDecisionProofs(s).constraints[0]
	if len(c.ZeroValue.EmptyAliases) != 1 || c.ZeroValue.EmptyAliases[0] != "prior" || c.ZeroValue.Expression != `":"+raw` {
		t.Fatal(c)
	}
	f := Finding{Category: "CM-G03", Evidence: c.ZeroValue.Globals[0], Reason: `历史输入参与拼接；空前值时结果为 ":"+raw。`, Preconditions: `先成功调用一次；此时prior非空，结果为 ":"+raw。`}
	if got := emptyValueFieldFailures(s, f, ""); len(got) != 1 || got[0].Check != "EMPTY_GLOBAL_NONEMPTY_PRIOR_NOT_ESTABLISHED" {
		t.Fatal(got)
	}
	f.Preconditions = `前次调用raw非空时，后续prior非空；空前值时结果为 ":"+raw。`
	if got := emptyValueFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal(got)
	}
	f.Preconditions = "此前调用过一次，此时prior非空。"
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
		t.Fatal(plan)
	}
	prefix := decisionFixture(t, strings.Replace(emptyPriorBody, `prior+":"+raw`, `prior+"/"+raw`, 1), false, "")
	f.Evidence = buildDecisionProofs(prefix).constraints[0].ZeroValue.Globals[0]
	f.Preconditions = `首次不体现历史缺陷，值为 "/"+raw，符合声明前缀；后续非空历史可能不符。`
	if got := emptyValueFieldFailures(prefix, f, ""); len(got) != 0 {
		t.Fatal("computed prefix used as unconditional business vulnerability", got)
	}
}
