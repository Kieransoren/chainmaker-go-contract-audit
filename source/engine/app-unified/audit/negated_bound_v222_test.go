package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestV222RecordedNegatedBoundWarning(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v222", "negated_bound_warning.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Suggestion    string `json:"suggestion"`
		SuggestionSHA string `json:"suggestion_sha256"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Suggestion == "" || Hash([]byte(v.Suggestion)) != v.SuggestionSHA {
		t.Fatal("recorded suggestion bytes changed")
	}
	if proposedUnsafeTransferBound(v.Suggestion, "receiverBalance") {
		t.Fatal("actual model warning was treated as affirmative unsafe advice")
	}
}

func TestV222NegatedBoundSuffixControls(t *testing.T) {
	for _, c := range []struct {
		name, text string
		unsafe     bool
	}{
		{"forbid_phrasing", "注意不要用 math.MaxInt-receiverBalance 的写法。", false},
		{"avoid_expression", "避免使用 MaxInt-receiverBalance 的表达式。", false},
		{"forbid_form", "不得采用 math.MaxInt - receiverBalance 的形式。", false},
		{"bracketed_warning", "不要用（math.MaxInt-receiverBalance）的写法。", true},
		{"existing_bare_warning", "不要用 math.MaxInt-receiverBalance。", false},
		{"positive_phrasing", "使用 math.MaxInt-receiverBalance 的写法。", true},
		{"positive_expression", "可采用 MaxInt-receiverBalance 的表达式。", true},
		{"double_negation", "不是不能用 math.MaxInt-receiverBalance 的写法。", true},
		{"unneeded_avoidance", "无需避免使用 MaxInt-receiverBalance 的表达式。", true},
		{"later_positive", "不要用 math.MaxInt-receiverBalance 的写法；仍可采用 math.MaxInt-receiverBalance。", true},
		{"warning_rejected", "不要用 math.MaxInt-receiverBalance 的写法是错误建议。", true},
		{"ambiguous_suffix", "不要用 math.MaxInt-receiverBalance 的写法也可安全计算。", true},
		{"other_symbol_not_target", "不要用 math.MaxInt-otherBalance 的写法。", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := proposedUnsafeTransferBound(c.text, "receiverBalance"); got != c.unsafe {
				t.Fatalf("want unsafe=%v got=%v: %s", c.unsafe, got, c.text)
			}
		})
	}
}
