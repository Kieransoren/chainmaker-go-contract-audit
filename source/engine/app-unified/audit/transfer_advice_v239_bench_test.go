package audit

import (
	"regexp"
	"strings"
	"testing"
)

var recordedComparison238 = regexp.MustCompile(`^(?:不是|并非|而非)(?:使用|采用|写成|用)?\s*(?:[\x60"“])?\s*$`)

func recordedBoundBaseline238(text, to string) bool {
	expr := regexp.MustCompile(`(?:math\.)?MaxInt\s*-\s*` + to)
	for _, clause := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("，,。；;\n", r) }) {
		for _, pos := range expr.FindAllStringIndex(clause, -1) {
			prefix := strings.TrimSpace(clause[:pos[0]])
			closing := transferAdviceClosingOnly.MatchString(clause[pos[1]:])
			comparison := recordedComparison238.MatchString(prefix)
			prohibition := transferAdviceProhibition.FindStringIndex(prefix)
			direct := prohibition != nil && !transferAdviceDoubleNegative.MatchString(strings.TrimSpace(prefix[:prohibition[0]]))
			if !closing || !(comparison || direct) {
				return true
			}
		}
	}
	return false
}

func BenchmarkV239BoundComparison(b *testing.B) {
	f := recordedBoundFinding239(b)
	for _, tc := range []struct{ name, text string }{
		{"recorded_exclusion", f.Suggestion},
		{"positive_unsafe", "receiverBalance > math.MaxInt-receiverBalance"},
		{"safe_amount_bound", "amount>=0; receiverBalance>math.MaxInt-amount"},
	} {
		for _, arm := range []struct {
			name string
			f    func(string, string) bool
		}{{"baseline238", recordedBoundBaseline238}, {"candidate239", proposedUnsafeTransferBound}} {
			b.Run(tc.name+"/"+arm.name, func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					arm.f(tc.text, "receiverBalance")
				}
			})
		}
	}
}
