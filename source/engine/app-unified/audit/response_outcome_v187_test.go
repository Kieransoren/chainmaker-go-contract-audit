package audit

import (
	"strings"
	"testing"
)

func TestV187DifferentResponseOutcomeNeverClaimsEqualPayloads(t *testing.T) {
	s := responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	checks := SourceResponseOutcomes(s)
	if len(checks) != 1 || checks[0].Sequence == nil || checks[0].Sequence.Version != "source-response-outcomes/1.0" || checks[0].OutcomeValue == nil || checks[0].PayloadForward == nil {
		t.Fatal("different outcome not represented", checks)
	}
	c := checks[0]
	if len(SourceStringSequences(s)) != 0 || c.ZeroValue != nil || c.InputCopy != nil {
		t.Fatal("constant response mixed into legacy equal-payload proof", c)
	}
	if c.OutcomeValue.Expression != `"::"+raw` {
		t.Fatal(c.OutcomeValue)
	}
	for i, item := range c.Sequence.Cases {
		last := item.Steps[1]
		want := "::current"
		if i%2 == 1 {
			want = "prior::current"
		}
		if last.Written != want || last.Returned == nil || *last.Returned != "accepted" {
			t.Fatal(item)
		}
	}
	text := sequencePreconditions(c)
	if !strings.Contains(text, "尝试写入") || !strings.Contains(text, "accepted") || strings.Contains(text, "载荷和成功返回值均为") {
		t.Fatal("different outcomes rendered equal", text)
	}
	if len(c.StatementOrder) != 4 || c.StatementOrder[0].Quote != "captured:=history" || c.StatementOrder[1].Quote != "history=raw" || !strings.HasPrefix(c.StatementOrder[2].Quote, "value:=captured+") {
		t.Fatal("capture/assignment/construction order lost", c.StatementOrder)
	}
	for _, e := range c.StatementOrder {
		if ValidateEvidence(s, e) != nil {
			t.Fatal(e)
		}
	}
}

func TestV187UncheckedFailureStillHasSuccessPayloadInSourceModel(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := responseFixture185(t, responseCaller185, helper, nil)
	checks := SourceResponseOutcomes(s)
	if len(checks) != 1 || checks[0].Sequence == nil {
		t.Fatal(checks)
	}
	c := checks[0]
	for _, item := range c.Sequence.Cases {
		for _, step := range item.Steps {
			if step.Returned == nil || *step.Returned != step.Written {
				t.Fatal("unchecked SDK failure incorrectly became Error/no Success", item)
			}
		}
	}
	if len(SourceStringSequences(s)) != 0 {
		t.Fatal("unchecked helper entered old checked interpreter")
	}
	text := sequencePreconditions(c, c.Sequence.Cases[3].ID)
	if !strings.Contains(text, "失败") || !strings.Contains(text, "仍返回 Success") || strings.Contains(text, "失败并走错误返回") {
		t.Fatal(text)
	}
}

func TestV187WriteInputCopyRejectsHistoricalRiskEvenWithDifferentOrUncheckedReturn(t *testing.T) {
	caller := `var history string;func record(raw string)protogo.Response{history=raw;value:=history;return persist(value)}`
	for name, helper := range map[string]string{
		"constant-ack": strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1),
		"unchecked":    `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`,
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, caller, helper, nil)
			checks := SourceResponseOutcomes(s)
			if len(checks) != 1 || checks[0].WriteInputCopy == nil || checks[0].Sequence != nil || checks[0].InputCopy != nil {
				t.Fatal("false equal-output or missing write-only copy proof", checks)
			}
			c := checks[0]
			f := Finding{Category: "CM-G03", Evidence: c.Evidence}
			got := semanticReviewChecks(s, f, ReviewDecision{Disposition: "accept"})
			if !strings.Contains(strings.Join(got, ","), "SEQUENTIAL_WRITE_INPUT_COPY_DOES_NOT_ESTABLISH_HISTORY_DEFECT") {
				t.Fatal("present historical risk retained for current input", got)
			}
		})
	}
}

func TestV187OutcomeLegacyAndEqualPayloadProofStayIndependent(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	if len(SourceStringSequences(s)) != 1 || len(SourceResponseOutcomes(s)) != 0 {
		t.Fatal("old1.1 proof duplicated")
	}
	s = responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	s.legacyReturnContracts = true
	s.decisionProofs = buildDecisionProofs(s)
	if len(SourceResponseOutcomes(s)) != 0 || len(SourceStringSequences(s)) != 0 {
		t.Fatal("legacy policy changed")
	}
}
