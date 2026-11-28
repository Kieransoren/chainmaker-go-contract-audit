package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func currentSnapshot207(t *testing.T, old Snapshot) Snapshot {
	t.Helper()
	dir := t.TempDir()
	for _, f := range old.Manifest.Files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
	if err := snapshotStage(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	return session.source
}
func TestV207SDKOutcomeSuccessAndNonnilStayDistinct(t *testing.T) {
	s, f := adviceFixture206(t)
	f.Reason += "这些输入均被写入并返回。"
	good := []string{"writeValue调用的PutState返回nil错误。", "若writeValue的PutState返回非nil错误，persist返回sdk.Error而非Success；若断言成功还要求该SDK写调用返回nil错误。", "PutState 返回 error == nil。", "SDK写入成功。", "writeValue返回nil。", "sdk.Instance.PutState返回nil错误。"}
	for _, text := range good {
		f.Preconditions = text
		if w := numericSDKEffectWitnesses206(s, f, ""); len(w) != 0 {
			t.Errorf("source-bound successful outcome rejected: %s %s", text, JSON(w))
		}
	}
	bad := []string{"PutState返回非nil错误。", "PutState未返回nil。", "SDK写入不成功。", "PutState返回nil不是必要前提。", "不要求PutState返回nil。", "notTheHelper返回nil。", "不要求SDK写入成功。", "PutState返回error!=nil。", "other.Instance.PutState返回nil。", "other.writeValue返回nil。", "可能PutState返回nil。"}
	for _, text := range bad {
		f.Preconditions = text
		if w := numericSDKEffectWitnesses206(s, f, ""); len(w) == 0 {
			t.Errorf("negative/unbound outcome approved: %s", text)
		}
	}
}
func TestV207ExplicitTrueAndFalseRejectionDirectionsReachProof(t *testing.T) {
	s, f := adviceFixture206(t)
	for _, tc := range []struct{ text, status string }{
		{`先判断 parsed<1||parsed>90，为真则返回 sdk.Error("range")。`, "EQUIVALENT_IN_BOUND_DOMAIN"},
		{`先判断 parsed<1||parsed>90，不满足即返回 sdk.Error("range")。`, "COUNTEREXAMPLE"},
		{`先判断 parsed>=1&&parsed<=90，不满足即返回 sdk.Error("range")。`, "EQUIVALENT_IN_BOUND_DOMAIN"},
		{`先判断 parsed>=1&&parsed<=90，为真则返回 sdk.Error("range")。`, "COUNTEREXAMPLE"},
	} {
		f.Suggestion = tc.text
		w := rangeAdviceWitnesses206(s, f, "")
		if len(w) != 1 || w[0].Proof.Status != tc.status {
			t.Errorf("explicit polarity not proved: %s %s", tc.text, JSON(w))
		}
	}
}
func TestV207RuntimeQuotedCriticismDoesNotHideLaterAssertions(t *testing.T) {
	old := returnFixture187(t, echoDeclaration187, canonicalRouter187, responseCaller185, responseHelper185, nil)
	s := currentSnapshot207(t, old)
	f := Finding{Category: "CM-G03", Evidence: SourceResponsePayloadFlows(s)[0].CallerDefinition, Reason: "按固定顺序读取历史并形成值。", Suggestion: "使用当前输入并保留写错误处理。"}
	criticism := `原reason中“不同节点/重启后结果不可复现”的表述超出了顺序源码范围，应该改为条件性描述。`
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, criticism), "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED") {
		t.Fatal("attributed quoted criticism treated as an assertion")
	}
	for _, text := range []string{criticism + "但实际结果不可复现。", `“结果不可复现”并非不成立。`, `不能说“结果不可复现”的表述超出了顺序源码范围。`} {
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, text), "SOURCE_RUNTIME_NONDETERMINISM_NOT_ESTABLISHED") {
			t.Error("later/double-negated runtime assertion hidden", text)
		}
	}
}
func TestV207ImmediateNativeQualifierIsLocalToItsOwnClaim(t *testing.T) {
	old, f := semanticsFixture204(t)
	s := currentSnapshot207(t, old)
	good := `“实际转移金额为A0+1”仅在0<=A0<MaxInt且各步无回绕时成立，不能作为无条件结论。`
	f.Reason = good
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
		t.Fatal("immediate conditional proposition rejected")
	}
	for _, text := range []string{`实际转移金额为A0+1。` + good, `“实际转移金额为A0+1”仅在并非A0<MaxInt时成立。`, `“实际转移金额为A0+1”仅在A0<MaxInt或A0=MaxInt时成立。`, good + "实际转移金额为A0+1。"} {
		f.Reason = text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
			t.Error("universal/negative/widened condition hidden", text)
		}
	}
}
