package audit

import (
	"strings"
	"testing"
)

func alignedBusinessDecision(c BusinessCheck) BusinessDecision {
	d := BusinessDecision{ID: c.ID, Disposition: "candidate_violation", Basis: "标记写入空字符串后不满足非空判重", Preconditions: "重复调用且状态读写成功；未验证链提交", Suggestion: "写入非空标记，显式检查读取与写入错误", EvidenceIDs: []string{c.ID}}
	repairs := map[string]bool{}
	for _, cause := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, cause.ID)
		if !repairs[cause.Repair] {
			d.RepairActions = append(d.RepairActions, cause.Repair)
			repairs[cause.Repair] = true
		}
	}
	return d
}

func TestReplayCausesDistinguishMissingReadFromEmptyMarker(t *testing.T) {
	for _, tc := range []struct{ body, code string }{{businessMark + businessWrite, "MARKER_READ_MISSING"}, {businessRead + strings.Replace(businessMark, `receiptID,"1"`, `receiptID,""`, 1) + businessWrite, "EMPTY_MARKER_WRITE"}} {
		_, s := businessFixture(t, tc.body)
		checks := checkReplayRequirements(s)
		if len(checks) != 1 || len(checks[0].Causes) != 1 || checks[0].Causes[0].Code != tc.code {
			t.Fatalf("%s %+v", tc.code, checks)
		}
		cause := checks[0].Causes[0]
		if cause.Evidence == nil || ValidateEvidence(s, *cause.Evidence) != nil {
			t.Fatal("unbound cause evidence")
		}
		s2 := s
		s2.Digest = Hash([]byte("different-source-policy"))
		different := checkReplayRequirements(s2)[0].Causes[0]
		if cause.ID == different.ID {
			t.Fatal("cause ID not source-bound")
		}
	}
}

func TestReplayCauseAndRepairClaimsRejectWrongRootCause(t *testing.T) {
	_, s := businessFixture(t, businessRead+strings.Replace(businessMark, `receiptID,"1"`, `receiptID,""`, 1)+businessWrite)
	c := checkReplayRequirements(s)[0]
	d := alignedBusinessDecision(c)
	if x := replayDecisionChecks(c, d); len(x) > 0 {
		t.Fatal(x)
	}
	for _, mutate := range []func(*BusinessDecision){
		func(d *BusinessDecision) { d.CauseIDs = []string{"foreign"} },
		func(d *BusinessDecision) { d.CauseIDs = append(d.CauseIDs, d.CauseIDs[0]) },
		func(d *BusinessDecision) { d.RepairActions = []string{"READ_AND_REJECT_DUPLICATE"} },
		func(d *BusinessDecision) { d.Basis = "GetState 读取当前状态而非已提交状态" },
		func(d *BusinessDecision) { d.Suggestion = "换成 GetStateWithExists 并检查错误" },
	} {
		bad := d
		bad.CauseIDs = append([]string{}, d.CauseIDs...)
		bad.RepairActions = append([]string{}, d.RepairActions...)
		mutate(&bad)
		out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{bad}, sdkReference(s))
		if e == nil || out[0].Status != "UNRESOLVED" {
			t.Fatalf("invalid business claims accepted: %+v", out)
		}
	}
	// A matching declaration does not certify natural-language semantics or fixes.
	if c.Status != "SOURCE_ONLY" {
		t.Fatal("source tool pretended model/human approval")
	}
}
