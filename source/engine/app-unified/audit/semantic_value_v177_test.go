package audit

import (
	"strings"
	"testing"
)

func TestV177CopyValueProofIsScopedAndRejectsHistoricalDependency(t *testing.T) {
	body := `var cache string
func record(raw string)protogo.Response{cache=raw;value:=cache;if e:=save(value);e!=nil{return cm.Error(e.Error())};return cm.Success([]byte(value))}`
	s := decisionFixture(t, body, false, "")
	cs := buildDecisionProofs(s).constraints
	if len(cs) != 1 || cs[0].InputCopy == nil || cs[0].InputCopy.Expression != "raw" || len(cs[0].InputCopy.Globals) != 1 || cs[0].SourceDigest != s.Digest {
		t.Fatal(cs)
	}
	f := Finding{Category: "CM-G03", Evidence: cs[0].InputCopy.Globals[0]}
	d := ReviewDecision{Disposition: "accept", Basis: "后续修改可能使用旧值，因此当前就是缺陷。"}
	if len(semanticReviewChecks(s, f, d)) == 0 {
		t.Fatal("unsupported positive accepted")
	}
	d.Disposition = "withdraw"
	if len(semanticReviewChecks(s, f, d)) != 0 {
		t.Fatal("scoped withdrawal blocked")
	}
	for _, bad := range []string{
		body + `func other()string{return cache}`,
		strings.Replace(body, "cache=raw;value:=cache", `prior:=cache;cache=raw;value:=prior+":"+raw`, 1),
		strings.Replace(body, "cache=raw;value:=cache", `cache=raw;if raw==""{return cm.Error("empty")};value:=cache`, 1),
	} {
		v := decisionFixture(t, bad, false, "")
		for _, c := range buildDecisionProofs(v).constraints {
			if c.InputCopy != nil {
				t.Fatal("copy proof beyond closed scope", c)
			}
		}
	}
	s.legacySemanticBounds = true
	for _, c := range buildDecisionProofs(s).constraints {
		if c.InputCopy != nil {
			t.Fatal("legacy changed")
		}
	}
}

func TestV177ExclusionScopeDoesNotHidePositiveOtherCategory(t *testing.T) {
	for _, tc := range []struct {
		basis string
		bad   bool
	}{
		{"符合CM-G01的排除条件。", true},
		{"时间进入账本，不构成CM-G04。", false},
		{"不符合CM-G01的排除条件，时间进入账本。", false},
		{"“符合CM-G01排除条件”不成立，时间实际写入。", false},
	} {
		got := categoryExclusionChecks(Finding{Category: "CM-G01"}, ReviewDecision{Disposition: "accept", Basis: tc.basis})
		if (len(got) > 0) != tc.bad {
			t.Fatal(tc, got)
		}
	}
}

func TestV177EmptyExpressionMustDescribeAnIndependentCase(t *testing.T) {
	f := &EmptyStringValueFact{Raw: "raw", Prefix: ":", Expression: `":"+raw`, EmptyAliases: []string{"prior"}}
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{`空前值时，结果为":"+raw。`, true},
		{`首次调用prior为空串，返回 ":"+raw。`, true},
		{`空前值时，结果为prior+":"+raw。`, false},
		{`空前值时，结果为previous+(":"+raw)。`, false},
		{`空前值时，结果为":"+raw+extra。`, false},
		{`结果为":"+raw，未说明空条件。`, false},
		{`空前值时，结果不是":"+raw。`, false},
	} {
		if got := independentEmptyValueCase(tc.text, f); got != tc.valid {
			t.Fatal(tc, got)
		}
	}
}

func TestV177CriticismDoesNotLicenseALaterPositiveClaim(t *testing.T) {
	s := decisionFixture(t, checkedCallerBody, false, "")
	f := Finding{Category: "CM-G02", Evidence: buildReviewBounds(s).forwards[0].caller}
	bad := `“save中已检查PutState错误”表述有误；但请保留save中PutState的错误检查。`
	if got := reviewBoundFieldFailures(s, f, bad); len(got) == 0 {
		t.Fatal("later assertion hidden")
	}
	bad = `“save中已检查PutState错误”但仍应执行该做法。`
	if got := reviewBoundFieldFailures(s, f, bad); len(got) == 0 {
		t.Fatal("unrelated contrast treated as criticism")
	}
}
