package audit

import (
	"strings"
	"testing"
)

func closedProofFixture(t *testing.T, transform func(string) string) (Snapshot, Finding) {
	t.Helper()
	s, _, _ := numericFactFixture(t, "int8", true)
	source := ""
	for _, f := range s.Manifest.Files {
		if strings.HasSuffix(f.Path, ".go") {
			source = string(f.Data)
		}
	}
	if transform != nil {
		source = transform(source)
	}
	s = fixture(t, source, `{"numeric_ranges":{"amount":{"min":1,"max":120}}}`)
	data := []byte("module p\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n")
	s.Manifest.Files = append(s.Manifest.Files, File{Path: "go.mod", Data: data, Size: len(data), SHA256: Hash(data)})
	s.Digest = Hash(JSON(s.Manifest))
	facts := buildSourceFacts(s)
	if len(facts.Numeric) != 1 {
		t.Fatal("trace unavailable")
	}
	return s, Finding{Category: "CM-G05", Evidence: facts.Numeric[0].Evidence, Reason: "所有允许范围都在窄化类型内", Suggestion: "保留范围检查"}
}
func TestHostWithdrawalWitnessIsSeparateFromOmittedModelClaim(t *testing.T) {
	s, f := closedProofFixture(t, nil)
	d := ReviewDecision{ID: "one", Disposition: "withdraw", Basis: "原始范围先校验且完全可表示，无窄化影响"}
	out, e := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].Disposition != "withdraw" || out[0].ClaimsStatus != "VERIFIED_HOST_WITHDRAWAL_WITNESS" || out[0].HostClaimActor != "HOST_SOURCE_VERIFIER" || len(out[0].Proposal.Claims) != 0 || len(out[0].HostClaims) != 1 {
		t.Fatal(out, e)
	}
}
func TestHostWitnessRefusesOpenShapesAndDifferentPolicies(t *testing.T) {
	for _, change := range []func(string) string{
		func(s string) string { return strings.Replace(s, `q:=int8(n);return`, `q:=int8(n);q++;return`, 1) },
		func(s string) string { return strings.Replace(s, `decode(raw)`, `decode("27")`, 1) },
		func(s string) string { return strings.Replace(s, `PutState("k","f",v)`, `PutState(key(),"f",v)`, 1) },
	} {
		s, f := closedProofFixture(t, change)
		if len(hostSafeWithdrawalWitness(s, f)) > 0 {
			t.Fatal("open source shape auto-withdrawn")
		}
	}
	s, f := closedProofFixture(t, nil)
	s.Policy.Numeric["amount"] = Range{1, 100}
	if len(hostSafeWithdrawalWitness(s, f)) > 0 {
		t.Fatal("different business range auto-withdrawn")
	}
	s, _, _ = numericFactFixture(t, "int8", false)
	f.Evidence = buildSourceFacts(s).Numeric[0].Evidence
	if len(hostSafeWithdrawalWitness(s, f)) > 0 {
		t.Fatal("unsafe narrowing auto-withdrawn")
	}
}
