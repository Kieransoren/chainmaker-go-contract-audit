package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const businessPreamble = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func InvokeContract(method string)protogo.Response{return settle("receipt","value")}
`
const businessRead = `used,e:=sdk.Instance.GetState("used",receiptID);if e!=nil{return sdk.Error(e.Error())};if used!=""{return sdk.Error("duplicate")};`
const businessMark = `if e:=sdk.Instance.PutState("used",receiptID,"1");e!=nil{return sdk.Error(e.Error())};`
const businessWrite = `if e:=sdk.Instance.PutState("settlements","item",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))`

func businessFixture(t *testing.T, body string) (string, Snapshot) {
	t.Helper()
	dir, _ := qualityFixture(t, businessPreamble+`func settle(receiptID,value string)protogo.Response{`+body+`}`)
	for n, text := range map[string]string{"go.mod": "module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", "audit-policy.json": `{"replay_protection":{"settle":{"identifier_parameter":"receiptID","marker_namespace":"used"}}}`} {
		if e := os.WriteFile(filepath.Join(dir, n), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return dir, s
}
func TestReplaySourceCheckDistinguishesMissingGuardFromUnknown(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{businessRead + businessMark + businessWrite, "GUARD_AND_MARKER_PRESENT"},
		{businessMark + businessWrite, "DECLARED_GUARD_MISSING"},
		{businessRead + businessWrite, "DECLARED_GUARD_MISSING"},
		{businessRead + strings.Replace(businessMark, `receiptID,"1"`, `receiptID,""`, 1) + businessWrite, "DECLARED_GUARD_MISSING"},
		{`verifyElsewhere(receiptID);` + businessRead + businessMark + businessWrite, "UNSUPPORTED_FLOW"},
		{`ns:="used";` + strings.ReplaceAll(businessRead, `"used",receiptID`, `ns,receiptID`) + businessMark + businessWrite, "UNSUPPORTED_FLOW"},
		{`alias:=receiptID;` + strings.ReplaceAll(businessRead, `"used",receiptID`, `"used",alias`) + businessMark + businessWrite, "UNSUPPORTED_FLOW"},
		{`if e:=sdk.Instance.PutState("settlements","item",value);e!=nil{return sdk.Error(e.Error())};` + businessRead + businessMark + `return sdk.Success([]byte(value))`, "DECLARED_GUARD_MISSING"},
	} {
		_, s := businessFixture(t, c.body)
		v := checkReplayRequirements(s)
		if len(v) != 1 || v[0].SourceStatus != c.want {
			t.Fatal(c.want, v)
		}
	}
}
func TestBusinessReviewCannotPromoteUnknownOrUnboundEvidence(t *testing.T) {
	_, s := businessFixture(t, businessMark+businessWrite)
	v := checkReplayRequirements(s)
	c := v[0]
	d := BusinessDecision{ID: c.ID, Disposition: "candidate_violation", Basis: "声明要求重复标记读取并拒绝，但源码只有写入", Preconditions: "需确认实际路由及调用范围；未验证链上提交", Suggestion: "增加 GetState 和 PutState，并检查错误，失败返回", EvidenceIDs: []string{c.ID}}
	for _, cause := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, cause.ID)
		d.RepairActions = append(d.RepairActions, cause.Repair)
	}
	out, e := applyBusinessReview(s, v, []BusinessDecision{d}, sdkReference(s))
	if e != nil || out[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
		t.Fatal(out, e)
	}
	d.EvidenceIDs = []string{"another"}
	if _, e := applyBusinessReview(s, v, []BusinessDecision{d}, sdkReference(s)); e == nil {
		t.Fatal("foreign evidence accepted")
	}
	_, s = businessFixture(t, `verifyElsewhere(receiptID);`+businessMark+businessWrite)
	v = checkReplayRequirements(s)
	d.ID = v[0].ID
	d.EvidenceIDs = []string{d.ID}
	d.Disposition = "source_consistent"
	if out, e := applyBusinessReview(s, v, []BusinessDecision{d}, sdkReference(s)); e == nil || out[0].Status != "UNRESOLVED" {
		t.Fatal("unknown flow promoted", out, e)
	}
}
func TestBusinessOnlyAuditUsesSameEntryAndKeepsHumanAndFixPending(t *testing.T) {
	dir, s := businessFixture(t, businessMark+businessWrite)
	calls := 0
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{}
			return Usage{Requests: 1}, nil
		}
		data := in.(map[string]interface{})
		checks := data["business_checks"].([]BusinessCheck)
		out.(*ReviewOutput).Decisions = []ReviewDecision{}
		out.(*ReviewOutput).BusinessDecisions = []BusinessDecision{{ID: checks[0].ID, Disposition: "candidate_violation", Basis: "源码未在状态调用之前读取和拒绝重复标记", Preconditions: "需实际到达声明函数，不据此证明链上提交", Suggestion: "使用 GetState 检查并通过 PutState 标记，显式检查错误并返回失败", EvidenceIDs: []string{checks[0].ID}}}
		for _, cause := range checks[0].Causes {
			out.(*ReviewOutput).BusinessDecisions[0].CauseIDs = append(out.(*ReviewOutput).BusinessDecisions[0].CauseIDs, cause.ID)
			out.(*ReviewOutput).BusinessDecisions[0].RepairActions = append(out.(*ReviewOutput).BusinessDecisions[0].RepairActions, cause.Repair)
		}
		return Usage{Requests: 1}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "business", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 2 || len(r.Quality.BusinessChecks) != 1 || r.Quality.BusinessChecks[0].Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" || r.Quality.Execution != "COMPLETE" || r.Quality.Semantics != "UNREVIEWED" || r.Gate != "REVIEW_REQUIRED" {
		t.Fatal(e, calls, r)
	}
	if len(r.Findings) != 0 || !strings.Contains(Markdown(r), "业务约束与审计范围") || len(auditScope(s, nil)) < 8 {
		t.Fatal("business/module scopes hidden")
	}
}
