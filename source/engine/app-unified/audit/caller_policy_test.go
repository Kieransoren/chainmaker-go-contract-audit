package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func callerFixture(t *testing.T, op, match, version, body string) (string, Snapshot) {
	t.Helper()
	dir := t.TempDir()
	if body == "" {
		body = `pk,e:=cm.GetSenderPk();if e!=nil{return e};org,e:=cm.GetSenderOrgId();if e!=nil{return e};if pk!="owner" OP org!="org"{return fmt.Errorf("forbidden")};return nil`
		body = strings.ReplaceAll(body, "cm.", "cm.Instance.")
		body = strings.ReplaceAll(body, "OP", op)
	}
	source := `package p;import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"fmt");func authorize()error{` + body + `};func record(){}`
	policy := Policy{Protected: map[string]string{"record": "authorize"}, Callers: map[string]CallerRequirement{"record": {PublicKey: "owner", Organization: "org", Match: match}}}
	for n, data := range map[string][]byte{"main.go": []byte(source), "audit-policy.json": JSON(policy), "go.mod": []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 " + version + "\n")} {
		if e := os.WriteFile(filepath.Join(dir, n), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return dir, s
}
func TestCallerPolicyMatchesExplicitAllAndAnyAndRetainsBoundWitness(t *testing.T) {
	for _, c := range []struct {
		op, match, status  string
		bypasses, findings int
	}{
		{"&&", "all", "UNAUTHORIZED_EQUALITY_CLASS_ACCEPTED", 2, 1},
		{"||", "all", "NO_COUNTEREXAMPLE_IN_SUPPORTED_SUBSET", 0, 0},
		{"&&", "any", "NO_COUNTEREXAMPLE_IN_SUPPORTED_SUBSET", 0, 0},
		{"||", "any", "PREDICATE_MISMATCH", 0, 0},
	} {
		t.Run(c.op+c.match, func(t *testing.T) {
			_, s := callerFixture(t, c.op, c.match, "v2.3.4", "")
			checks := checkCallerPolicies(s, sdkReference(s))
			if len(checks) != 1 || checks[0].Status != c.status || len(checks[0].Cases) != 4 {
				t.Fatal(checks)
			}
			count := 0
			for _, r := range checks[0].Cases {
				if !r.ExpectedAllowed && r.SourceGuardAllows {
					count++
				}
			}
			if count != c.bypasses {
				t.Fatal(count)
			}
			findings := callerPolicyFindings(checks)
			if len(findings) != c.findings {
				t.Fatal(findings)
			}
			for _, f := range findings {
				if ValidateEvidence(s, f.Evidence) != nil || f.Review != "UNREVIEWED" || f.Verification != "UNVERIFIED" {
					t.Fatal(f)
				}
			}
		})
	}
}
func TestCallerToolUnsupportedIsUnknownAndDoesNotRunTargetCode(t *testing.T) {
	for _, body := range []string{
		`panic("must not execute")`,
		`return helper()`,
		`for {};return nil`,
		`if true{return nil};return fmt.Errorf("no")`,
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if len(pk)>0{return nil};return fmt.Errorf("no")`,
		`pk,e:=cm.Instance.GetCreatorPk();if e!=nil{return e};if pk=="owner"{return nil};return fmt.Errorf("no")`,
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if pk=="owner"{e=fmt.Errorf("no");return e};return nil`,
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if pk=="another-trusted-key"{return nil};return fmt.Errorf("no")`,
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};org,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if pk==org{return nil};return fmt.Errorf("no")`,
	} {
		_, s := callerFixture(t, "&&", "all", "v2.3.4", body)
		checks := checkCallerPolicies(s, sdkReference(s))
		if len(checks) != 1 || checks[0].Status != "UNSUPPORTED" || len(callerPolicyFindings(checks)) != 0 {
			t.Fatal(body, checks)
		}
	}
	_, s := callerFixture(t, "&&", "all", "v2.3.3", "")
	if checkCallerPolicies(s, sdkReference(s))[0].Status != "UNSUPPORTED" {
		t.Fatal("borrowed unavailable SDK reference")
	}
}
func TestCallerToolSingleFieldDoesNotAssumeUnspecifiedOrganization(t *testing.T) {
	_, s := callerFixture(t, "&&", "all", "v2.3.4", `pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if pk!="owner"{return fmt.Errorf("no")};return nil`)
	s.Policy.Callers["record"] = CallerRequirement{PublicKey: "owner", Match: "all"}
	c := checkCallerPolicies(s, sdkReference(s))
	if c[0].Status != "NO_COUNTEREXAMPLE_IN_SUPPORTED_SUBSET" || len(c[0].Cases) != 2 {
		t.Fatal(c)
	}
	_, s = callerFixture(t, "&&", "all", "v2.3.4", "")
	s.Policy.Callers["record"] = CallerRequirement{PublicKey: "owner", Match: "all"}
	if checkCallerPolicies(s, sdkReference(s))[0].Status != "UNSUPPORTED" {
		t.Fatal("unconstrained identity read treated as exhaustive")
	}
}
func TestCallerPolicyRejectsUnstatedOrUnboundRequirements(t *testing.T) {
	for _, p := range []Policy{
		{Protected: map[string]string{"record": "authorize"}, Callers: map[string]CallerRequirement{"record": {PublicKey: "owner"}}},
		{Callers: map[string]CallerRequirement{"record": {PublicKey: "owner", Match: "all"}}},
		{Protected: map[string]string{"record": "authorize"}, Callers: map[string]CallerRequirement{"record": {Match: "all"}}},
		{Protected: map[string]string{"record": "authorize"}, Callers: map[string]CallerRequirement{"record": {PublicKey: " owner", Match: "any"}}},
	} {
		if validateCallerRequirements(p) == nil {
			t.Fatal("ambiguous policy accepted", p)
		}
	}
}
func TestCallerToolUsesSameRunAndAblationDoesNotGrantApproval(t *testing.T) {
	dir, s := callerFixture(t, "&&", "all", "v2.3.4", "")
	for _, disabled := range []bool{false, true} {
		calls := 0
		caller := func(_ context.Context, _ ModelConfig, prompt string, _ interface{}, out interface{}) (Usage, error) {
			calls++
			if prompt == discoveryContract {
				out.(*ModelOutput).Findings = []ModelFinding{}
			} else {
				out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "candidate-0001", Disposition: "accept", Basis: "source checked within limits"}}
			}
			return Usage{Requests: 1}, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "caller policy", Mode: "audit", Model: qualityTestConfig(), DisableCallerToolsForEvaluation: disabled}, caller)
		wantCalls, wantFindings := 2, 1
		if disabled {
			wantCalls, wantFindings = 1, 0
		}
		if e != nil || calls != wantCalls || len(r.Findings) != wantFindings || r.SourceDigest != s.Digest || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted {
			t.Fatal(e, calls, r)
		}
	}
}
func TestAbsentCallerRequirementsKeepLegacyModelInputShape(t *testing.T) {
	s := fixture(t, "package p\nfunc f(){}", "")
	session := &unifiedSession{source: s, r: Report{Quality: &QualityReport{SDK: sdkReference(s), Observations: sourceObservations(s)}}}
	data := sourceInput(session)
	if _, ok := data["caller_policy_checks"]; ok {
		t.Fatal("unexpected caller tool context")
	}
	policy := string(JSON(s.Policy))
	if strings.Contains(policy, "caller_requirements") {
		t.Fatal("legacy payload shape changed")
	}
	if data["source_facts"] == nil || data["host_effect_scope_contract"] == nil {
		t.Fatal(fmt.Sprint(data))
	}
	var decoded map[string]interface{}
	if json.Unmarshal(JSON(data), &decoded) != nil {
		t.Fatal("invalid payload")
	}
}
