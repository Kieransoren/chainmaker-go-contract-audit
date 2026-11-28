package audit

import "testing"

func TestWithdrawalVerdict(t *testing.T) {
	cases := []struct {
		name, category, decision, basis string
		block                           bool
	}{
		{"stored decision", "CM-G03", "withdraw", "包级可变状态写入影响业务，违反CM-G03规则。", true},
		{"own category", "CM-G06", "withdraw", "该路径确实违反 CM-G06 规则。", true},
		{"own permission conclusion", "CM-G06", "withdraw", "结论：权限绕过风险成立。", true},
		{"reentry conclusion", "CM-G07", "withdraw", "Reentrancy is confirmed.", true},
		{"business premise conditional", "CM-G07", "withdraw", "若另有可见回调，则重入风险成立。", false},
		{"English conditional", "CM-G07", "withdraw", "If runtime permits callbacks, reentrancy is confirmed.", false},
		{"negated", "CM-G03", "withdraw", "初始赋值，不违反 CM-G03 规则。", false},
		{"quoted", "CM-G03", "withdraw", "原报告声称：违反 CM-G03 规则。", false},
		{"superseded verdict", "CM-G07", "withdraw", "重入风险成立。复核后发现没有可达的跨合约调用。", false},
		{"different category", "CM-G06", "withdraw", "此处违反 CM-G03 规则。", false},
		{"an uncertainty", "CM-G07", "unresolved", "重入风险成立。", false},
		{"valid withdrawal", "CM-G03", "withdraw", "limit 在初始化时赋值，业务入口仅将其用于比较。", false},
		{"ordinary retention", "CM-G06", "accept", "权限绕过风险成立。", false},
		{"question", "CM-G06", "withdraw", "这是否违反 CM-G06 规则？", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := withdrawalAffirmsFinding(Finding{Category: tc.category}, ReviewDecision{Disposition: tc.decision, Basis: tc.basis})
			if got != tc.block {
				t.Fatalf("got %v for %q", got, tc.basis)
			}
		})
	}
}

func TestWithdrawalDecisionInReview(t *testing.T) {
	_, source := qualityFixture(t, "package p\nvar tally int\nfunc record() { tally++ }\n")
	findings := Scan(source).Findings
	var found Finding
	for _, f := range findings {
		if f.Category == "CM-G03" {
			found = f
			break
		}
	}
	if found.Category == "" {
		t.Fatal("missing static control")
	}
	record := CandidateRecord{ID: "candidate-0001", Original: found, Draft: found}
	decision := ReviewDecision{ID: record.ID, Disposition: "withdraw", Basis: "违反 CM-G03 规则。"}
	out, err := applyReview(source, []CandidateRecord{record}, ReviewOutput{Decisions: []ReviewDecision{decision}}, sdkReference(source))
	if err != nil {
		t.Fatal(err)
	}
	c := out[0]
	if c.Disposition != "unresolved" || c.Proposal == nil || c.Proposal.Basis != decision.Basis || c.Basis == decision.Basis {
		t.Fatalf("proposal/effective decision mismatch: %+v", c)
	}
	for _, check := range c.Checks {
		if check == withdrawalPolarityCheck {
			if _, ok := sourceReviewRepairFeedback213(source, check); !ok {
				t.Fatal("correction route missing")
			}
			return
		}
	}
	t.Fatal("missing withdrawal check")
}
