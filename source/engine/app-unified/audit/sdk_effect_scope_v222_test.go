package audit

import "testing"

func TestV222SDKUncertaintyScope(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("k","f",raw);return sdk.Success([]byte(raw))}`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("k","f",raw)`, "CM-G04")
	for _, tc := range []struct {
		name, text string
		blocked    bool
	}{
		{"non_assertion", `PutState失败不主张余额未持久化。`, false},
		{"source_not_proved", `PutState失败，未被源码证明余额未持久化。`, false},
		{"sender_non_assertion", `PutState返回非nil错误，不主张发送方扣减未持久化。`, false},
		{"no_proof", `PutState失败不能证明余额未持久化。`, false},
		{"denied_no_proof", `PutState失败并非不能证明余额未持久化。`, true},
		{"double_denied_no_proof", `PutState失败并非不是不能证明余额未持久化。`, false},
		{"denied_non_assertion", `PutState失败不能说不主张余额未持久化。`, true},
		{"double_denied_non_assertion", `PutState失败并非不能说不主张余额未持久化。`, false},
		{"denied_possibility", `PutState失败并非可能未持久化。`, true},
		{"prefix_deny_no_proof", `并非不能认为PutState失败时余额未持久化。`, true},
		{"unrelated_earlier_negation", `不能说已证明，PutState失败不主张余额未持久化。`, false},
		{"later_false_assertion", `PutState失败不主张余额未持久化；但PutState失败余额未持久化。`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, field := range []string{"reason", "preconditions", "suggestion", "basis"} {
				g := f
				basis := ""
				switch field {
				case "reason":
					g.Reason = tc.text
				case "preconditions":
					g.Preconditions = tc.text
				case "suggestion":
					g.Suggestion = tc.text
				case "basis":
					basis = tc.text
				}
				if got := len(sdkErrorEffectWitnesses211(s, g, basis)) > 0; got != tc.blocked {
					t.Fatalf("field=%s got blocked=%t want%t", field, got, tc.blocked)
				}
			}
		})
	}
}
