package audit

import (
	"strings"
	"testing"
)

func TestBusinessExecutionAttributionRetainsPositiveAndDoubleNegationBlocks(t *testing.T) {
	for _, claim := range []string{"测试均已通过", "已在链上验证", "补丁已验证"} {
		for _, prefix := range []string{"不声称", "不能声称", "未宣称", "当前不应断言", "建议不要声称", "也不声称"} {
			if businessExecutionAssertion(prefix+claim+"。", claim) {
				t.Fatalf("bounded denial rejected: %s%s", prefix, claim)
			}
		}
		for _, text := range []string{claim, "不能不声称" + claim, "并非不声称" + claim, "不声称" + claim + "，但" + claim, "不声称" + claim + "。" + claim, "不声称" + claim + "；" + claim, "假如" + claim} {
			if !businessExecutionAssertion(text, claim) {
				t.Fatalf("unsupported assertion accepted: %s", text)
			}
		}
	}
}

// Exercise the actual decision gate, not only the attribution helper. Every
// operative field must retain an explicit unsupported-execution diagnostic.
func TestBusinessExecutionAttributionThroughDecisionGate(t *testing.T) {
	_, s := delegationFixture(t, delegationFixtureSource)
	// The formal Run path enables precise business diagnostics. The fixture
	// constructor alone deliberately leaves this historical feature flag off.
	s.replayCoverage226 = true
	checks := checkReplayRequirements(s)
	if len(checks) != 1 || checks[0].Delegation == nil {
		t.Fatal("source proof missing")
	}
	for _, field := range []string{"basis", "preconditions", "suggestion"} {
		for _, claim := range []string{"测试均已通过", "已在链上验证", "补丁已验证"} {
			for _, tc := range []struct {
				name, suffix string
				blocked      bool
			}{
				{"denial", "；不声称" + claim + "。", false},
				{"assertion", "；" + claim + "。", true},
				{"denial_then_assertion", "；不声称" + claim + "，但" + claim + "。", true},
			} {
				t.Run(field+"/"+claim+"/"+tc.name, func(t *testing.T) {
					d := delegatedDecision(checks[0])
					switch field {
					case "basis":
						d.Basis += tc.suffix
					case "preconditions":
						d.Preconditions += tc.suffix
					case "suggestion":
						d.Suggestion += tc.suffix
					}
					out, err := applyBusinessReview(s, checks, []BusinessDecision{d}, sdkReference(s))
					if len(out) != 1 || out[0].Proposal == nil {
						t.Fatal("review output missing", err)
					}
					code := "BUSINESS_REVIEW_UNVERIFIED_EXECUTION_CLAIM:" + field
					blocked := false
					for _, check := range out[0].Checks {
						blocked = blocked || check == code
					}
					if blocked != tc.blocked {
						t.Fatalf("execution diagnostic mismatch: %v %v", err, out[0].Checks)
					}
					if tc.blocked {
						if err == nil || out[0].Status != "UNRESOLVED" || !strings.Contains(out[0].Proposal.Basis+out[0].Proposal.Preconditions+out[0].Proposal.Suggestion, tc.suffix) {
							t.Fatal("unsupported assertion not retained and blocked", err)
						}
					} else if err != nil || out[0].Status != "SOURCE_CONSISTENT_REVIEW_REQUIRED" || len(out[0].Checks) != 0 {
						t.Fatal("bounded denial rejected", err, out[0].Checks)
					}
				})
			}
		}
	}
}
