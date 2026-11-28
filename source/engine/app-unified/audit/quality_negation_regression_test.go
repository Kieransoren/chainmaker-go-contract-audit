package audit

import (
	"strings"
	"testing"
)

func TestGuardRejectionListsAreCheckedWithoutLosingNegation(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	f.Reason = "越界样例（如 121、256、-1）均被守卫拒绝，不构成绕过"
	if got := factualChecks(s, f); len(got) > 0 {
		t.Fatal(got)
	}
	f.Reason = "如 1、120 均被守卫拒绝，不能绕过"
	if got := strings.Join(factualChecks(s, f), ","); !strings.Contains(got, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE") {
		t.Fatal("false rejection not checked", got)
	}
}

func TestVisibilityCauseNegationIsClauseBounded(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"GetState 读取当前状态而非已提交状态", true},
		{"该问题源于空标记，而非 GetState 当前状态与已提交状态的可见性差异", false},
		{"根因并非 GetState 当前状态与已提交状态区别", false},
		{"不是标记的问题。GetState 读取当前状态而非已提交状态", true},
	} {
		if got := assertsGetStateVisibilityCause(strings.ToLower(tc.text)); got != tc.want {
			t.Fatalf("%s got %v", tc.text, got)
		}
	}
}
