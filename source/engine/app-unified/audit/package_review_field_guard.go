package audit

import (
	"go/ast"
	"go/parser"
	"strings"
)

const packageReviewReasonIsAdvice = "PACKAGE_REVIEW_REASON_REPEATS_SUGGESTION"
const packageReviewPremiseIsParser = "PACKAGE_REVIEW_PREMISE_ONLY_NAMES_PARSER"

// A valid JSON field name establishes neither the role of the text nor its
// support in source. Leave ambiguous prose to review and preserve the evidence.
func packageReviewFieldChecks(c CandidateRecord) []string {
	if c.Disposition != "revise" {
		return nil
	}
	d := effectiveCandidateDecision244(c)
	if d == nil || d.Patch == nil {
		return nil
	}
	proposed := patchFinding(c.Draft, d.Patch)
	var checks []string
	if proposed.Reason != c.Draft.Reason && strings.TrimSpace(proposed.Reason) == strings.TrimSpace(proposed.Suggestion) {
		checks = append(checks, packageReviewReasonIsAdvice)
	}
	if proposed.Preconditions != c.Draft.Preconditions && typedIntegerFinding(c.Original) &&
		premiseOnlyNamesIntegerParser(c.Original, proposed.Preconditions) {
		checks = append(checks, packageReviewPremiseIsParser)
	}
	return checks
}

func premiseOnlyNamesIntegerParser(original Finding, premise string) bool {
	premise = strings.TrimSpace(premise)
	expr, err := parser.ParseExpr(premise)
	if err != nil || !strings.Contains(original.Evidence.Quote, premise) {
		return false
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	return ok && original.Fact == "strconv."+method.Sel.Name
}
