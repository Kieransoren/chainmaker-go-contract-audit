package audit

import (
	"go/ast"
	"go/parser"
	"regexp"
	"strings"
)

var immediateSDKAnaphora = regexp.MustCompile(`^[ \t]*且[ \t]*(该调用)`)
var unsafeSDKAntecedent = regexp.MustCompile(`不|未|无|非|没有|可能|也许|或许|有时|偶尔|声称|据称|或者|或|、|(?i:\b(?:not|may|might|optional|never)\b|n['’]t)`)

// Recognize only an immediate, unique anaphor after an explicit canonical call
// whose receiver and EVERY argument match the source-bound write. No general
// pronoun resolution, cross-sentence inference, observed SDK success or ledger
// claim is introduced. Original prose/byte offsets remain untouched in reports.
func normalizeImmediateSDKAnaphora(text string, start, end int, d SourceSDKDependency216, out []byte) {
	if d.Path222 == nil || start < 0 || end <= start || end > len(text) || len(out) != len(text) || strings.Count(text, "该调用") != 1 {
		return
	}
	loc := immediateSDKAnaphora.FindStringSubmatchIndex(text[end:])
	if loc == nil {
		return
	}
	pronounStart, pronounEnd := end+loc[2], end+loc[3]
	if len(d.SDKMethod) > pronounEnd-pronounStart {
		return
	}
	expr, err := parser.ParseExpr(text[start:end])
	if err != nil {
		return
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return
	}
	// Unlike old bare-method shorthand, a pronoun needs an explicit SDK receiver.
	if _, ok = call.Fun.(*ast.SelectorExpr); !ok || !sdkPathCallMatches222(text[start:end], d) {
		return
	}
	prefix := afterBoundary215(text[:start], "。；;\n")
	// Abstain on a complex negative/uncertain antecedent clause, even when its
	// negation might concern another fact (e.g. 非空). Only the narrow positive
	// grammar is added here; it does not relax existing direct-method parsing.
	if unsafeSDKAntecedent.MatchString(prefix) {
		return
	}
	// A quoted/code-string antecedent is data, not a success-path assumption.
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}, {"‘", "’"}} {
		if strings.LastIndex(prefix, pair[0]) > strings.LastIndex(prefix, pair[1]) {
			return
		}
	}
	for _, quote := range []string{"\"", "'", "`"} {
		if len(quotePositions215(prefix, quote))%2 != 0 {
			return
		}
	}
	// Preserve the suffix (nil/err polarity, uncertainty, post-denial and quotes)
	// for the existing outcome verifier. Never copy a success outcome from args.
	maskProse217(out, pronounStart, pronounEnd, d.SDKMethod)
}
