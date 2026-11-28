package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func decisionFixture(t *testing.T, body string, caller bool, version string) Snapshot {
	t.Helper()
	source := `package p
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"fmt")
func save(x string)error{return cm.Instance.PutState("vault","value",x)}
func allow()error{org,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if org!="org"{return fmt.Errorf("forbidden")};return nil}
` + body
	dir, _ := qualityFixture(t, source)
	if version == "" {
		version = "v2.3.4"
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 "+version+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if caller {
		p := Policy{Protected: map[string]string{"record": "allow"}, Callers: map[string]CallerRequirement{"record": {PublicKey: "owner", Organization: "org", Match: "all"}}}
		if err := os.WriteFile(filepath.Join(dir, "audit-policy.json"), JSON(p), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const checkedCallerBody = `func record(raw string)protogo.Response{if e:=allow();e!=nil{return cm.Error(e.Error())};if e:=save(raw);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(raw))}`
const checkedReadBody = `func record(raw string)protogo.Response{_ = save(raw);v,problem:=cm.Instance.GetState("vault","value");if problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(v))}`

func TestCallerCounterexampleBlocksFalseWithdrawalAndRetainsModelProposal(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, true, "")
	fs := callerPolicyFindings(checkCallerPolicies(s, sdkReference(s)))
	if len(fs) != 1 {
		t.Fatal(fs)
	}
	c := CandidateRecord{ID: "candidate-0001", Original: fs[0], Draft: fs[0]}
	d := ReviewDecision{ID: c.ID, Disposition: "withdraw", Basis: "The organization is checked; missing the declared key check is not a mismatch."}
	u, err := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || u[0].Disposition != "unresolved" || !strings.Contains(strings.Join(u[0].Checks, ","), "CALLER_WITHDRAWAL_CONTRADICTS_SOURCE_COUNTEREXAMPLE") || u[0].Proposal.Disposition != "withdraw" || len(u[0].DecisionConstraints) != 1 {
		t.Fatal(err, u)
	}
	w := u[0].DecisionConstraints[0]
	if w.SourceDigest != s.Digest || len(w.Counterexamples) != 1 || w.Counterexamples[0].ExpectedAllowed || !w.Counterexamples[0].SourceGuardAllows || ValidateEvidence(s, w.Operation) != nil || ValidateEvidence(s, w.Condition) != nil {
		t.Fatal(w)
	}
	legacy, err := applyReviewConfigured(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s), false)
	if err != nil || legacy[0].Disposition != "withdraw" || len(legacy[0].DecisionConstraints) != 0 {
		t.Fatal("legacy replay changed", err, legacy)
	}
}

func TestCallerConstraintNeedsActualCheckedGuardBeforeTransparentWrite(t *testing.T) {
	for _, tc := range []struct{ name, body, version string }{
		{"uncalled", `func record(){}`, ""},
		{"after-write", `func record(raw string)protogo.Response{if e:=save(raw);e!=nil{return cm.Error(e.Error())};if e:=allow();e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(raw))}`, ""},
		{"unknown-helper", strings.Replace(checkedCallerBody, "save(raw)", "unknown(raw)", 1), ""},
		{"unknown-sdk", checkedCallerBody, "v2.3.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := decisionFixture(t, tc.body, true, tc.version)
			for _, c := range buildDecisionProofs(s).constraints {
				if c.Kind == "forbidden_identity_reaches_write_path" {
					t.Fatal("unsupported reachability assumed", c)
				}
			}
		})
	}
}

func TestWriteFailureSuccessPathRequiresTheSubsequentRead(t *testing.T) {
	s := decisionFixture(t, checkedReadBody, false, "")
	proofs := buildDecisionProofs(s).constraints
	if len(proofs) != 1 || proofs[0].Kind != "write_failure_then_checked_read" {
		t.Fatal("missing checked-read suffix proof", proofs)
	}
	// A full-source AI candidate can cite a helper call beyond the direct-call
	// static rule's scope. The same review gate must validate that candidate.
	f := Finding{Category: "CM-G04", Evidence: proofs[0].Operation}
	f.Reason = "无论写入是否成功都继续 GetState 并返回 sdk.Success。"
	f.Preconditions = "PutState 返回错误。"
	f.Suggestion = "检查并传播写入错误，保留现有读取错误处理。"
	d := ReviewDecision{ID: "candidate-0001", Disposition: "accept", Basis: f.Reason}
	c := CandidateRecord{ID: d.ID, Original: f, Draft: f}
	u, err := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || u[0].Disposition != "unresolved" || len(u[0].DecisionConstraints) != 1 {
		t.Fatal(err, u)
	}
	plan := buildRepairFieldPlan(s, u[0])
	if len(plan.RequiredPatchFields) != 2 || plan.RequiredPatchFields[0] != "reason" || plan.RequiredPatchFields[1] != "preconditions" {
		t.Fatal(plan)
	}
	reason := "写入错误被丢弃；仅当后续 GetState 成功时才可能返回 sdk.Success，读取失败则返回 sdk.Error。"
	pre := "PutState 失败，且随后的 GetState 成功返回 nil error。"
	d.Disposition = "revise"
	d.Basis = reason
	d.Patch = &ReviewPatch{Reason: &reason, Preconditions: &pre}
	u, err = applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if err != nil || u[0].Disposition != "revise" || len(u[0].Checks) != 0 {
		t.Fatal(err, u)
	}
}

func TestReadSuccessPhrasesDoNotAcceptNegationOrFailureAlternatives(t *testing.T) {
	for _, text := range []string{"GetState 不成功", "GetState 未成功", "GetState 无论成功失败", "GetState 失败或成功"} {
		if readSuccessSpecified(text) {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"随后的 GetState 成功", "GetState 读取成功", "GetState err == nil"} {
		if !readSuccessSpecified(text) {
			t.Fatal(text)
		}
	}
}

func TestReadPathProofFailsClosedAndIsDeterministic(t *testing.T) {
	for _, body := range []string{
		strings.Replace(checkedReadBody, "if problem!=nil{return cm.Error(problem.Error())}", "if problem!=nil{return cm.Success(nil)}", 1),
		strings.Replace(checkedReadBody, "save(raw)", "unknown(raw)", 1),
		strings.Replace(checkedReadBody, "GetState(", "GetStateUnverified(", 1),
		strings.Replace(checkedReadBody, "_ = save(raw)", "save:=func(string)error{return nil};_ = save(raw)", 1),
	} {
		s := decisionFixture(t, body, false, "")
		if len(buildDecisionProofs(s).constraints) != 0 {
			t.Fatal("unproved suffix admitted", body)
		}
	}
	s := decisionFixture(t, checkedReadBody+"\n"+strings.ReplaceAll(checkedReadBody, "record(", "another("), false, "")
	first := string(JSON(buildDecisionProofs(s)))
	for i := 0; i < 12; i++ {
		if string(JSON(buildDecisionProofs(s))) != first {
			t.Fatal("unstable proof ordering")
		}
	}
}

func TestForeignClaimRepairDoesNotRelaxTheSourceClaimVerifier(t *testing.T) {
	_, source := qualityFixture(t, "package p\nvar cache string\n")
	e := Evidence{File: "main.go", Start: 10, End: 26, StartLine: 2, EndLine: 2, Quote: "var cache string"}
	if ValidateEvidence(source, e) != nil {
		t.Fatal("fixture evidence")
	}
	f := Finding{Category: "CM-G03", Evidence: e, Reason: "future edits may use residual cache", Preconditions: "hypothetical", Suggestion: "inspect"}
	c := CandidateRecord{ID: "candidate-0001", Original: f, Draft: f}
	d := ReviewDecision{ID: c.ID, Disposition: "withdraw", Basis: "No current business use.", Claims: []EvidenceClaim{{FactID: "foreign", Kind: "assignment_order"}}}
	checked, err := applyReview(source, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(source))
	if err != nil || checked[0].Disposition != "unresolved" {
		t.Fatal(err, checked)
	}
	s := &unifiedSession{source: source, r: Report{Quality: &QualityReport{SDK: sdkReference(source), Calls: []QualityCall{{Stage: "candidate_review", Usage: Usage{CostKnownUSD: true, InputTokens: 10, OutputTokens: 10}}}}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		if len(item["required_claim_facts"].([]map[string]string)) != 0 {
			t.Fatal("borrowed another candidate's fact")
		}
		corrected := d
		corrected.Claims = nil
		out.(*ReviewOutput).Decisions = []ReviewDecision{corrected}
		return Usage{Requests: 1, CostKnownUSD: true, InputTokens: 10, OutputTokens: 10}, nil
	}
	u, err := s.repairReview(context.Background(), []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, checked, nil)
	if err != nil || calls != 1 || u[0].Disposition != "withdraw" || len(u[0].Checks) != 0 || s.r.Quality.ReviewRepair.InitialOutput.Decisions[0].Claims[0].FactID != "foreign" {
		t.Fatal(err, u, s.r.Quality.ReviewRepair)
	}
}

func TestRecordedV171ReviewConstraintsRetainFailuresWithoutNewInference(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	paths, _ := filepath.Glob(filepath.Join(root, "outputs/quality-v1.7.1-mixed/block-*/checkpoint/attempt/store/*/*/report.json"))
	if root == "" || len(paths) == 0 {
		t.Skip("preserved v171 experiment not included")
	}
	if len(paths) != 28 {
		t.Fatal("incomplete preserved experiment", len(paths))
	}
	changed := 0
	for _, path := range paths {
		var report Report
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &report) != nil {
			t.Fatal(err, path)
		}
		source, err := SnapshotDir(filepath.Join(filepath.Dir(path), "source"))
		source.legacySemanticBounds = true // This test isolates the v171/v172 decision policy.
		if err != nil || source.Digest != report.SourceDigest {
			t.Fatal("source digest mismatch", path, err)
		}
		var first *ReviewOutput
		for _, call := range report.Quality.Calls {
			if call.Stage == "candidate_review" {
				var output ReviewOutput
				if call.Error != "" || json.Unmarshal([]byte(call.RawOutput), &output) != nil {
					t.Fatal("invalid preserved review", path)
				}
				first = &output
			}
		}
		if first == nil {
			continue
		}
		old, err := applyReviewConfigured(source, report.Quality.Candidates, *first, sdkReference(source), false)
		if err != nil {
			t.Fatal(path, err)
		}
		next, err := applyReview(source, report.Quality.Candidates, *first, sdkReference(source))
		if err != nil {
			t.Fatal(path, err)
		}
		for i := range old {
			if old[i].Disposition != report.Quality.Candidates[i].Disposition {
				t.Fatal("legacy proposal reconstruction changed", path, old[i])
			}
			if next[i].Disposition != old[i].Disposition {
				if next[i].Disposition != "unresolved" || (next[i].Draft.Category != "CM-G04" && next[i].Draft.Category != "CM-G06") || len(next[i].DecisionConstraints) == 0 {
					t.Fatal("unexpected changed gate", path, next[i])
				}
				changed++
			}
		}
	}
	if changed != 3 {
		t.Fatal("changed-denominator differs from the predeclared two state reports and one false identity withdrawal", changed)
	}
	t.Log("28 pinned reports; 3 previously admitted decisions now unresolved; no model requests or semantic approval")
}
