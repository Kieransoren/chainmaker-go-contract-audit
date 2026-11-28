package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const identityExclusiveMatchUnspecified = "SOURCE_IDENTITY_EXCLUSIVE_MATCH_UNSPECIFIED"

func identityReadTuple(fn factFunction) bool {
	decl := fn.decl
	if decl.Recv != nil || decl.Body == nil || decl.Type.Params.NumFields() != 0 || !closedCallShape212(decl) ||
		strings.Join(resultTypesR05(fn), ",") != "string,string,error" || len(decl.Body.List) != 4 {
		return false
	}
	s := decl.Body.List
	first, left, ok := replayAssignedCallR04(s[0], 2)
	second, right, otherOK := replayAssignedCallR04(s[2], 2)
	if !ok || !otherOK || len(left.Args) != 0 || len(right.Args) != 0 {
		return false
	}
	a, b := sdkCallName(left, fn.unit.imports), sdkCallName(right, fn.unit.imports)
	if !(a == "GetSenderOrgId" && b == "GetSenderPk" || a == "GetSenderPk" && b == "GetSenderOrgId") {
		return false
	}
	firstValue, aOK := replayAssignedIDR04(first, 0)
	firstErr, aeOK := replayAssignedIDR04(first, 1)
	secondValue, bOK := replayAssignedIDR04(second, 0)
	secondErr, beOK := replayAssignedIDR04(second, 1)
	if !aOK || !aeOK || !bOK || !beOK || firstValue.Obj == secondValue.Obj {
		return false
	}
	g, ok := s[1].(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return false
	}
	condition, ok := unparen217(g.Cond).(*ast.BinaryExpr)
	if !ok || condition.Op != token.NEQ || !sameID211(condition.X, firstErr) || !namedBuiltinR03(condition.Y, "nil") {
		return false
	}
	reject, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(reject.Results) != 3 || !sameID211(reject.Results[2], firstErr) {
		return false
	}
	zeroA, za := literalString(reject.Results[0])
	zeroB, zb := literalString(reject.Results[1])
	ret, ok := s[3].(*ast.ReturnStmt)
	return za && zb && zeroA == "" && zeroB == "" && ok && len(ret.Results) == 3 &&
		sameID211(ret.Results[0], firstValue) && sameID211(ret.Results[1], secondValue) && sameID211(ret.Results[2], secondErr)
}

func identitySourceMismatch(expr ast.Expr, value *ast.Ident) bool {
	c, ok := unparen217(expr).(*ast.BinaryExpr)
	if !ok || c.Op != token.NEQ {
		return false
	}
	literal, known := literalString(unparen217(c.Y))
	return known && literal != "" && sameID211(unparen217(c.X), value)
}

// Match the origin of both values and the actual guard's four equality
// classes. The protected-method mapping alone does not declare BOTH policy.
func delegatedIdentityAtLeastOne(s Snapshot, f Finding) bool {
	if f.Category != "CM-G06" || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return false
	}
	x, owner, ok := semanticOwner218(s, f)
	if !ok || owner.decl.Type.Params.NumFields() != 0 || strings.Join(resultTypesR05(owner), ",") != "error" ||
		!closedCallShape212(owner.decl) || len(owner.decl.Body.List) != 4 || !delegationSDKStable(x) {
		return false
	}
	protected := false
	for _, name := range s.Policy.Protected {
		protected = protected || name == owner.decl.Name.Name
	}
	if !protected {
		return false
	}
	list := owner.decl.Body.List
	assignment, read, ok := replayAssignedCallR04(list[0], 3)
	if !ok || len(read.Args) != 0 {
		return false
	}
	a, aOK := replayAssignedIDR04(assignment, 0)
	b, bOK := replayAssignedIDR04(assignment, 1)
	e, eOK := replayAssignedIDR04(assignment, 2)
	helper, found := adviceSourceCallee(x, read, owner.unit)
	if !aOK || !bOK || !eOK || a.Obj == b.Obj || !ordinaryErrorGuardR06(list[1], e) || !found || !identityReadTuple(helper) {
		return false
	}
	g, ok := list[2].(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return false
	}
	bothMismatch, ok := unparen217(g.Cond).(*ast.BinaryExpr)
	if !ok || bothMismatch.Op != token.LAND ||
		!(identitySourceMismatch(bothMismatch.X, a) && identitySourceMismatch(bothMismatch.Y, b) ||
			identitySourceMismatch(bothMismatch.X, b) && identitySourceMismatch(bothMismatch.Y, a)) {
		return false
	}
	reject, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(reject.Results) != 1 {
		return false
	}
	deny, ok := replayCallR04(reject.Results[0], 1)
	if !ok || !packageCall211(deny, owner.unit, "errors", "New") {
		return false
	}
	_, literal := literalString(deny.Args[0])
	ret, ok := list[3].(*ast.ReturnStmt)
	return literal && ok && len(ret.Results) == 1 && namedBuiltinR03(ret.Results[0], "nil")
}

var broadIdentityMatch = regexp.MustCompile(`(?:至少[有]?一项(?:匹配|满足)|(?:二者|两者)之一(?:即可|便可)|任一项(?:匹配|满足)即可)`)
var otherIdentityBypass = regexp.MustCompile(`绕过(?:另(?:外)?一项|另一(?:个|项)?身份)(?:校验|条件|检查|要求)?`)
var exclusiveIdentityScope = regexp.MustCompile(`(?:恰(?:好|有)?|仅)(?:有)?一项(?:匹配|满足)|另(?:外)?一项(?:明确)?不(?:匹配|满足|等于)`)

func affirmativeExclusiveScope(clause string) bool {
	for _, loc := range exclusiveIdentityScope.FindAllStringIndex(clause, 12) {
		if !immediateNegation207(clause[:loc[0]]) && sourceConditionOccurrence218(clause, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func delegatedIdentityScopeFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	var result []RepairFieldFailure
	for _, field := range []struct{ name, text string }{{"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, loc := range otherIdentityBypass.FindAllStringIndex(field.text, 12) {
			before := afterBoundary215(field.text[:loc[0]], "。；;\n")
			after := field.text[loc[1]:]
			if end := strings.IndexAny(after, "。；;\n"); end >= 0 {
				after = after[:end]
			}
			if !broadIdentityMatch.MatchString(before) || affirmativeExclusiveScope(before+after) ||
				!sourceConditionOccurrence218(field.text, loc[0], loc[1]) || immediateNegation207(before) {
				continue
			}
			if delegatedIdentityAtLeastOne(s, f) {
				result = append(result, RepairFieldFailure{Field: field.name, Check: identityExclusiveMatchUnspecified, Text: field.text})
			}
			break
		}
	}
	return result
}
