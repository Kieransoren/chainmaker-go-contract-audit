package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTypedTransferRouterPreservesValuesAndStillRejectsFalseFacts(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	trace := buildTransferTraces(s)[0]
	c := TransferClaim{FactID: trace.ID, Kind: "negative_amount_path", Bits: 32, From: "20", To: "40", Amount: "-10", Allows: boolRef(true), FromAfter: "30", ToAfter: "30", Wrap: boolRef(false), TotalBefore: "60", TotalAfter: "60"}
	raw := string(JSON(map[string]interface{}{"decisions": []map[string]interface{}{{"candidate_id": "candidate-0001", "disposition": "accept", "basis": "unchanged text", "claims": []TransferClaim{c}}}}))
	out, w, ok := routeMisfiledTransferClaims(raw)
	if !ok || w.OriginalSHA != Hash([]byte(raw)) || out.Decisions[0].Basis != "unchanged text" || len(out.Decisions[0].Claims) != 0 || !strings.Contains(raw, `"claims"`) {
		t.Fatal(out, w, ok)
	}
	f := Finding{Category: "CM-G05", Evidence: trace.Evidence}
	if checks, _ := verifyTransferClaims(s, f, out.Decisions[0]); len(checks) > 0 {
		t.Fatal(checks)
	}
	badClaim := c
	badClaim.FromAfter = "31"
	bad := string(JSON(map[string]interface{}{"decisions": []map[string]interface{}{{"candidate_id": "candidate-0001", "disposition": "accept", "basis": "unchanged text", "claims": []TransferClaim{badClaim}}}}))
	r, _, ok := routeMisfiledTransferClaims(bad)
	if !ok {
		t.Fatal("routing must not secretly correct numeric values")
	}
	if checks, _ := verifyTransferClaims(s, f, r.Decisions[0]); len(checks) == 0 {
		t.Fatal("misrouted false arithmetic accepted")
	}
}

func TestTypedTransferRouterRejectsAmbiguityAndSchemaSmuggling(t *testing.T) {
	claim := `{"fact_id":"tf_00000000000000000000000000000000","kind":"fully_guarded_arithmetic"}`
	base := `{"decisions":[{"candidate_id":"candidate-0001","disposition":"withdraw","basis":"keep","claims":[` + claim + `]}]}`
	for _, raw := range []string{
		strings.Replace(base, `"claims":`, `"transfer_claims":[],"claims":`, 1),
		strings.Replace(base, `"kind":"fully_guarded_arithmetic"`, `"kind":"fully_guarded_arithmetic","extra":true`, 1),
		strings.Replace(base, `"basis":"keep"`, `"basis":"keep","basis":"overwrite"`, 1),
		strings.Replace(base, claim, claim+`,{"fact_id":"numeric","kind":"safe_range"}`, 1),
		strings.Replace(base, `"decisions":`, `"unknown":1,"decisions":`, 1),
		base + `{}`,
	} {
		if _, _, ok := routeMisfiledTransferClaims(raw); ok {
			t.Fatal("ambiguous content routed", raw)
		}
	}
	var ordinary ReviewOutput
	if json.Unmarshal([]byte(base), &ordinary) == nil && len(ordinary.Decisions) == 0 {
		t.Fatal("test fixture invalid")
	}
}

func TestTransferProseExplicitNegativeControls(t *testing.T) {
	for _, text := range []string{"无有符号算术回绕", "不发生有符号算术回绕", "算术不溢出", "无回绕"} {
		if !explicitTransferNoWrap(text) {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"不要使用 math.MaxInt-receiverBalance", "避免采用 math.MaxInt-receiverBalance"} {
		if proposedUnsafeTransferBound(text, "receiverBalance") {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"使用 math.MaxInt-receiverBalance", "不要使用该式；改用 math.MaxInt-receiverBalance", "不要使用 math.MaxInt-receiverBalance；再计算 math.MaxInt-receiverBalance"} {
		if !proposedUnsafeTransferBound(text, "receiverBalance") {
			t.Fatal(text)
		}
	}
}
