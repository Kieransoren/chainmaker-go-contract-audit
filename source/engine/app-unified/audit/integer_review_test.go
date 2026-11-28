package audit

import (
	"strings"
	"testing"
)

func TestIntegerRuleTextAndLegacyVersion(t *testing.T) {
	tests := []struct {
		name, call, tail   string
		wantDec, wantFloat bool
	}{
		{"atoi", "num.Atoi(text)", "v--", true, false},
		{"signed", "num.ParseInt(text,10,64)", "v--", true, false},
		{"unsigned", "num.ParseUint(text,10,32)", "v--", true, false},
		{"increment", "num.Atoi(text)", "v++", false, false},
		{"different-name", "num.Atoi(text)", "other--", false, false},
		{"later-condition", "num.Atoi(text)", "if other > 0 {v--}", false, false},
		{"separate-statement", "num.Atoi(text)", "other++; v--", false, false},
		{"float", "num.ParseFloat(text,64)", "v--", false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code := "package main\nimport num \"strconv\"\nfunc read(text string, other int) { v,_ := " + tc.call + "; " + tc.tail + "; _=v }"
			_, s := qualityFixture(t, code)
			get := func(r ScanResult) Finding {
				t.Helper()
				for _, f := range r.Findings {
					if f.Category == "CM-G05" && f.Kind == "EXACT" {
						return f
					}
				}
				t.Fatal("missing parse finding")
				return Finding{}
			}
			now, old := get(Scan(s)), get(scan(s, legacyDetectionRulesR57))
			if old.ID != now.ID || now.Evidence != old.Evidence || !strings.Contains(old.Suggestion, "浮点") {
				t.Fatal("legacy rule or finding identity changed")
			}
			if strings.Contains(now.Suggestion, "浮点") != tc.wantFloat || strings.Contains(now.Suggestion, "递减前") != tc.wantDec {
				t.Fatalf("advice mismatch: %s", now.Suggestion)
			}
		})
	}
}

func TestEmptyClaimReviewDoesNotChangeEvidenceRequirements(t *testing.T) {
	prompt := qualityReviewPrompt(false)
	integer := Finding{Category: "CM-G05", Kind: "EXACT", Origin: "RULE", Fact: "strconv.Atoi", Reason: integerParseReason}
	for _, tc := range []struct {
		name    string
		mutate  func(map[string]interface{}, map[string]interface{})
		enabled bool
	}{
		{"empty", func(p, c map[string]interface{}) {}, true},
		{"other-review", func(p, c map[string]interface{}) { c["finding"] = Finding{Category: "CM-G06"} }, false},
		{"unknown-list", func(p, c map[string]interface{}) { delete(c, "required_claim_facts") }, false},
		{"numeric-claims", func(p, c map[string]interface{}) {
			c["required_claim_facts"] = []map[string]string{{"fact_id": "num-1"}}
		}, false},
		{"transfer-claims", func(p, c map[string]interface{}) {
			c["required_transfer_facts"] = []map[string]string{{"fact_id": "x"}}
		}, false},
		{"mixed-batch", func(p, c map[string]interface{}) {
			p["candidates"] = []map[string]interface{}{c, {"finding": Finding{Category: "CM-G07"}}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := map[string]interface{}{"finding": integer, "required_claim_facts": []map[string]string{}, "required_transfer_facts": []map[string]string{}}
			p := map[string]interface{}{"source_facts": &SourceFacts{}, "candidates": []map[string]interface{}{c}}
			tc.mutate(p, c)
			got := emptyClaimReviewPrompt(prompt, p)
			if strings.Contains(got, emptyReviewClaimContract) != tc.enabled || (!tc.enabled && got != prompt) {
				t.Fatal("changed wrong protocol")
			}
		})
	}
}

func TestIntegerDecisionFloatDirections(t *testing.T) {
	src := Finding{Category: "CM-G05", Kind: "EXACT", Origin: "RULE", Fact: "strconv.Atoi", Reason: integerDecrementReason}
	for _, tc := range []struct {
		wording string
		fail    bool
	}{
		{"增加对浮点 NaN/Inf 的检查", true},
		{"浮点输入还需拒绝非有限值", true},
		{"本解析无需增加对浮点 NaN/Inf 的检查", false},
		{"对输入字符串 NaN 检查 Atoi 返回的错误", false},
		{"在递减之前拒绝解析错误并校验范围", false},
	} {
		for _, field := range []int{0, 1, 2, 3} {
			proposed := Finding{}
			parts := []*string{&proposed.Reason, &proposed.Preconditions, &proposed.Suggestion}
			basis := ""
			if field == 3 {
				basis = tc.wording
			} else {
				*parts[field] = tc.wording
			}
			if inappropriateFloatAdvice(src, proposed, basis) != tc.fail {
				t.Fatalf("wrong grade on %q", tc.wording)
			}
			floating := src
			floating.Fact = "strconv.ParseFloat"
			if inappropriateFloatAdvice(floating, proposed, basis) {
				t.Fatal("rejected legitimate floating-point advice")
			}
		}
	}
}
