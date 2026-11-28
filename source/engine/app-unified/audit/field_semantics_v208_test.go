package audit

import (
	"strings"
	"testing"
)

func orderFixture208(t *testing.T, global, parameter string) (Snapshot, Finding) {
	caller := `var previousReceipt string;func record(raw string)protogo.Response{value:=previousReceipt+"|"+raw;previousReceipt=raw;return persist(value)}`
	caller = strings.ReplaceAll(strings.ReplaceAll(caller, "previousReceipt", global), "raw", parameter)
	s := returnFixture187(t, echoDeclaration187, canonicalRouter187, caller, responseHelper185, nil)
	s.contentPolarity205 = true
	s.fieldSemantics208 = true
	s.outcomeScopes207 = true
	flow := SourceResponsePayloadFlows(s)[0]
	return s, Finding{Category: "CM-G03", Evidence: flow.CallerDefinition}
}

func TestV208SourceBoundNarrativeOrderAndFieldIsolation(t *testing.T) {
	s, f := orderFixture208(t, "previousReceipt", "raw")
	bad := `record读取包级变量previousReceipt，将其与本次输入拼接后写入账本（value:=previousReceipt+"|"+raw），随后又用本次输入覆盖该变量。`
	f.Reason = bad
	w := sourceOrderWitnesses208(s, f, "赋值在写入前。")
	if len(w) != 1 || w[0].Field != "reason" || w[0].Earlier.Kind != "GLOBAL_ASSIGN" || w[0].Later.Kind != "SDK_WRITE_ATTEMPT" || w[0].Claim != bad[w[0].Start:w[0].End] || w[0].SourceDigest != s.Digest {
		t.Fatalf("wrong reason hidden by correct basis: %s", JSON(w))
	}
	f.Reason = "读取旧值后先用raw覆盖previousReceipt，随后写入账本。"
	if w := sourceOrderWitnesses208(s, f, ""); len(w) != 0 {
		t.Fatalf("correct source order: %s", JSON(w))
	}
	f.Reason = "源码事件如上。"
	if w := sourceOrderWitnesses208(s, f, bad); len(w) != 1 || w[0].Field != "basis" {
		t.Fatalf("wrong basis missed: %s", JSON(w))
	}
	s.fieldSemantics208 = false
	if len(sourceOrderWitnesses208(s, f, bad)) != 0 {
		t.Fatal("legacy policy changed")
	}
}

func TestV208OrderCriticismHypothesesAndLaterPositive(t *testing.T) {
	s, f := orderFixture208(t, "retained", "incoming")
	bad := `读取retained并写入账本，随后用incoming覆盖retained。`
	for _, text := range []string{"不能说" + bad, "若" + bad, "“" + strings.TrimSuffix(bad, "。") + "”不符合源码。"} {
		f.Reason = text
		if w := sourceOrderWitnesses208(s, f, ""); len(w) > 0 {
			t.Errorf("nonassertion rejected %s %s", text, JSON(w))
		}
	}
	for _, text := range []string{bad, "不是不能说" + bad, "不能说" + bad + "实际" + bad} {
		f.Reason = text
		if len(sourceOrderWitnesses208(s, f, "")) == 0 {
			t.Errorf("positive assertion missed %s", text)
		}
	}
	for _, text := range []string{`other先写入账本，随后用incoming覆盖different。`, `读取retained后执行诊断写日志，随后用incoming覆盖retained。`} {
		f.Reason = text
		if len(sourceOrderWitnesses208(s, f, "")) != 0 {
			t.Errorf("foreign target bound: %s", text)
		}
	}
}

func TestV208DeleteOnlyTransferAcceptanceCounterexample(t *testing.T) {
	s := stageFixture196(t)
	s.fieldSemantics208 = true
	s.outcomeScopes207 = true
	s.claimEvidence203 = true
	analysis := SourceNativeStages196(s)
	s.nativeStages196 = &analysis
	trace := oneStageTrace196(t, s)
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence, Suggestion: `删除amount++，使加减使用原始amount，同时在amount==MaxInt时拒绝，并保留现有错误处理。`}
	w := nativeAdviceDomainWitnesses208(s, f, "")
	if len(w) != 2 {
		t.Fatalf("expected32/64-bit counterexamples: %s", JSON(w))
	}
	for _, v := range w {
		c := v.RetainedGuardCase
		if !c.Parsed || !c.Allows || c.Wrap || c.FromAfter != "0" || c.ToAfter != c.Amount || c.TotalAfter != c.TotalBefore || v.Claim != f.Suggestion[v.Start:v.End] {
			t.Fatalf("invalid delete-only witness %s", JSON(v))
		}
	}
	for _, text := range []string{`删除amount++，保留所有守卫与错误处理。`, `删除amount++，不要在amount==MaxInt时拒绝。`, `删除amount++，在amount==MaxInt时不拒绝。`, `删除amount++，otheramount==MaxInt时拒绝。`, `删除amount++，amount==MaxInt_extra时拒绝。`, `若保留amount++，需要在amount==MaxInt时拒绝。`, `删除amount++。若业务批准新上限，可另行在amount==MaxInt时拒绝。`} {
		f.Suggestion = text
		if len(nativeAdviceDomainWitnesses208(s, f, "")) != 0 {
			t.Errorf("unbound/not required repair rejected: %s", text)
		}
	}
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{`删除amount++，在amount==MaxInt时不应返回sdk.Error。`, false},
		{`删除amount++，不是不要在amount==MaxInt时拒绝。`, true},
		{`删除amount++，在amount==MaxInt时不是不拒绝。`, true},
	} {
		f.Suggestion = tc.text
		if (len(nativeAdviceDomainWitnesses208(s, f, "")) > 0) != tc.bad {
			t.Errorf("wrong local denial: %s", tc.text)
		}
	}
}
