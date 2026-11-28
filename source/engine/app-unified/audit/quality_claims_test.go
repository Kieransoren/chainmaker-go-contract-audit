package audit

import (
	"strings"
	"testing"
)

func boolRef(v bool) *bool { return &v }
func TestEvidenceClaimsBindSourcePolicyAndActualArithmetic(t *testing.T) {
	s, f, n := numericFactFixture(t, "int8", false)
	d := ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "numeric_bypass", Input: "257", Parsed: boolRef(true), Converted: "1", Passes: boolRef(true)}}}
	if checks, status := verifyEvidenceClaims(s, f, d); len(checks) > 0 || status != "VERIFIED_WITHIN_SOURCE_SCOPE" {
		t.Fatal(checks, status)
	}
	for _, mutate := range []func(*EvidenceClaim){func(c *EvidenceClaim) { c.Converted = "129" }, func(c *EvidenceClaim) { c.Input = "385"; c.Converted = "-127" }, func(c *EvidenceClaim) { c.FactID = "f_foreign" }, func(c *EvidenceClaim) { c.Parsed = nil }, func(c *EvidenceClaim) { c.Input = "1"; c.Converted = "1" }} {
		bad := d
		bad.Claims = append([]EvidenceClaim{}, d.Claims...)
		mutate(&bad.Claims[0])
		if checks, _ := verifyEvidenceClaims(s, f, bad); len(checks) == 0 {
			t.Fatal("invalid claim accepted", bad)
		}
	}
	copySource := s
	copySource.Digest = Hash([]byte("different policy snapshot"))
	copySource.qualityFacts = nil
	if checks, _ := verifyEvidenceClaims(copySource, f, d); len(checks) == 0 {
		t.Fatal("claim reused across source/policy digest")
	}
	d.Claims = append(d.Claims, d.Claims[0])
	if checks, _ := verifyEvidenceClaims(s, f, d); !strings.Contains(strings.Join(checks, ","), "DUPLICATE") {
		t.Fatal(checks)
	}
}
func TestValidStructuredClaimDoesNotApproveWrongProse(t *testing.T) {
	s, f, n := numericFactFixture(t, "int8", false)
	f.Reason = "385 回绕为 129，因此通过范围检查"
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "257→1 可通过守卫，原始值超出范围", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "numeric_bypass", Input: "257", Parsed: boolRef(true), Converted: "1", Passes: boolRef(true)}}}
	out, e := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].ClaimsStatus != "VERIFIED_WITHIN_SOURCE_SCOPE" || out[0].Disposition != "unresolved" {
		t.Fatal("valid arithmetic claim approved false explanation", out, e)
	}
}

func TestSafeRangeAndRequiredOrderClaims(t *testing.T) {
	s, f, n := numericFactFixture(t, "int16", true)
	d := ReviewDecision{Disposition: "withdraw", Claims: []EvidenceClaim{{FactID: n.ID, Kind: "safe_narrowing_range"}}}
	if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) > 0 {
		t.Fatal(checks)
	}
	d.Disposition = "accept"
	if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) == 0 {
		t.Fatal("safe range used to accept a defect")
	}
	s = fixture(t, factPrefix+`var memo string
func record(raw string)any{v:=memo+raw;memo=raw;return store(v)}`, "")
	o := buildSourceFacts(s).Orders[0]
	f = Finding{Category: "CM-G03", Evidence: o.Evidence}
	d = ReviewDecision{Disposition: "accept", Claims: []EvidenceClaim{{FactID: o.ID, Kind: "assignment_order", Before: boolRef(true)}}}
	if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) > 0 {
		t.Fatal(checks)
	}
	d.Claims[0].Before = boolRef(false)
	if checks, _ := verifyEvidenceClaims(s, f, d); len(checks) == 0 {
		t.Fatal("reverse source order accepted")
	}
	s = fixture(t, factPrefix+`var memo string
func record(raw string)any{memo=raw;v:=memo;memo="changed";return store(v)}`, "")
	if len(buildSourceFacts(s).Orders) != 0 {
		t.Fatal("multiple assignments collapsed into a single order proof")
	}
}
