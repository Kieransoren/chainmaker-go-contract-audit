package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const adviceSource206 = `package p
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
func persist(raw string)any{parsed,err:=strconv.ParseInt(raw,10,64);if err!=nil{return sdk.Error(err.Error())};narrowed:=int8(parsed);if narrowed<1||narrowed>90{return sdk.Error("range")};value:=strconv.Itoa(int(narrowed));if err:=writeValue(value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
`

func hasAdviceCheck206(checks []string, code string) bool {
	for _, c := range checks {
		if c == code {
			return true
		}
	}
	return false
}

func adviceFixture206(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"main.go": adviceSource206, "go.mod": "module fixture\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", "audit-policy.json": `{"numeric_ranges":{"entry":{"min":1,"max":90}}}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	s := session.source
	if len(factsFor(s).Numeric) != 1 {
		t.Fatal("missing numeric source fixture")
	}
	f := Finding{Category: "CM-G05", Evidence: factsFor(s).Numeric[0].Evidence, Reason: "先窄化使越界输入通过原范围守卫，例如257→1。", Preconditions: "解析成功且SDK写入成功。", Suggestion: `先判断 parsed<1||parsed>90，越界即返回 sdk.Error("range")，保留解析与写错误处理。`}
	return s, f
}

func TestV206FalseRejectPredicateReachesMainGateAndRepairPlan(t *testing.T) {
	s, f := adviceFixture206(t)
	f.Suggestion = `先判断 parsed<1||parsed>90，不满足则返回 sdk.Error("range")，通过后再转换。`
	if !hasAdviceCheck206(candidateChecks(s, f, sdkReference(s)), "NUMERIC_ADVICE_REJECT_PREDICATE_COUNTEREXAMPLE") {
		t.Fatal("inverse rejection advice passed main gate")
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{ID: "one", Original: f, Draft: f})
	if !strings.Contains(strings.Join(plan.RequiredPatchFields, ","), "suggestion") {
		t.Fatal("failed suggestion absent from bounded repair plan", plan)
	}
}

func TestV206SDKSuccessScopeIsRequiredForAssertedNumericWrite(t *testing.T) {
	s, f := adviceFixture206(t)
	f.Reason += "这些输入均被写入并返回。"
	for _, text := range []string{"输入可被解析并通过范围检查。", "不涉及SDK读写成功与否的假设。"} {
		f.Preconditions = text
		if !hasAdviceCheck206(candidateChecks(s, f, sdkReference(s)), "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_UNSPECIFIED") && !hasAdviceCheck206(candidateChecks(s, f, sdkReference(s)), "NUMERIC_SDK_EFFECT_SUCCESS_PRECONDITION_DENIED") {
			t.Fatal("unqualified SDK effect passed", text)
		}
		p := buildRepairFieldPlan(s, CandidateRecord{ID: "one", Original: f, Draft: f})
		if !strings.Contains(strings.Join(p.RequiredPatchFields, ","), "preconditions") {
			t.Fatal("missing SDK dependency field", p)
		}
	}
}

func TestV206CorrectPredicatesAndGuardOnlyReasonStaySupported(t *testing.T) {
	s, f := adviceFixture206(t)
	for _, text := range []string{f.Suggestion, `先判断 parsed>=1&&parsed<=90，不满足则返回 sdk.Error("range")。`, `不要先判断 parsed<1||parsed>90，不满足则返回 sdk.Error("range")；应按越界条件为真时拒绝。`} {
		f.Suggestion = text
		for _, c := range candidateChecks(s, f, sdkReference(s)) {
			if strings.HasPrefix(c, "NUMERIC_ADVICE_") || strings.HasPrefix(c, "NUMERIC_SDK_EFFECT_") {
				t.Fatal("supported predicate rejected", text, c)
			}
		}
	}
	f.Preconditions = "解析成功，越界原值通过窄化后的范围检查。"
	for _, c := range candidateChecks(s, f, sdkReference(s)) {
		if strings.HasPrefix(c, "NUMERIC_SDK_EFFECT_") {
			t.Fatal("guard passage mistaken for successful SDK outcome", c)
		}
	}
}

func TestV206BasisEffectsUseTheActualCandidatePrerequisites(t *testing.T) {
	s, f := adviceFixture206(t)
	basis := "通过范围检查，随后被写入并返回。"
	w := numericSDKEffectWitnesses206(s, f, basis)
	if len(w) != 0 {
		t.Fatal("correct actual SDK prerequisite lost", w)
	}
	f.Preconditions = "解析成功，原值越界而窄化值通过范围检查。"
	w = numericSDKEffectWitnesses206(s, f, basis)
	if len(w) != 1 || w[0].Field != "basis" {
		t.Fatal("basis-only effect not checked", w)
	}
	projected := f
	projected.Reason = basis
	projected.Preconditions = ""
	projected.Suggestion = ""
	if w := numericSDKEffectWitnesses206(s, projected, ""); len(w) != 0 {
		t.Fatal("contextless legacy projection invented prerequisites", w)
	}
}
