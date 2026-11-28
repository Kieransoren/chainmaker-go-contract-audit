package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

const SemanticGuardPolicy218 = "source-semantic-obligations/1.0"

type SDKGuardProof218 struct {
	ID               string   `json:"proof_id"`
	SourceDigest     string   `json:"source_digest"`
	Function         string   `json:"function"`
	Method           string   `json:"sdk_method"`
	Aliases          []string `json:"source_sdk_aliases"`
	SDKStatus        string   `json:"sdk_reference_status"`
	SDKInterfaceSHA  string   `json:"sdk_reference_sha256"`
	FunctionEvidence Evidence `json:"function_evidence"`
	Call             Evidence `json:"sdk_call"`
	Guard            Evidence `json:"error_guard"`
	Success          Evidence `json:"success_return"`
	Required         string   `json:"required_source_condition"`
	Scope            string   `json:"scope"`
}

// The grammar below proves a necessary terminal nil-error condition only.
// It neither proves prefix reachability nor assumes anything about SDK effects.
func semanticOwner218(s Snapshot, f Finding) (*flowIndex211, factFunction, bool) {
	if !s.semanticGuards218 || ValidateEvidence(s, f.Evidence) != nil || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest {
		return nil, factFunction{}, false
	}
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest && a.BusinessPolicyDigest == Hash(JSON(s.Policy)) {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil || !x.strictBindings {
		return nil, factFunction{}, false
	}
	var owner factFunction
	count := 0
	for _, fn := range x.ordered {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			owner = fn
			count++
		}
	}
	return x, owner, count == 1
}
func responseFunction218(f factFunction) bool {
	r := f.decl.Type.Results
	if f.decl.Recv != nil || f.decl.Body == nil || r == nil || len(r.List) != 1 || len(r.List[0].Names) != 0 || !closedCallShape212(f.decl) {
		return false
	}
	t, ok := r.List[0].Type.(*ast.SelectorExpr)
	if !ok || t.Sel.Name != "Response" {
		return false
	}
	p, ok := t.X.(*ast.Ident)
	return ok && p.Obj == nil && f.unit.imports[p.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
}
func strictErrorGuard218(g *ast.IfStmt, id *ast.Ident, u *factUnit) bool {
	if g == nil || id == nil || id.Obj == nil || !errorReject(g, id, u.imports) {
		return false
	}
	ret := g.Body.List[0].(*ast.ReturnStmt)
	c := ret.Results[0].(*ast.CallExpr)
	if c.Ellipsis.IsValid() || len(c.Args) != 1 || !packageCall211(c, u, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error") {
		return false
	}
	msg, ok := c.Args[0].(*ast.CallExpr)
	if !ok || msg.Ellipsis.IsValid() || len(msg.Args) != 0 {
		return false
	}
	sel, ok := msg.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Error" && sameID211(sel.X, id)
}
func byteConversion218(e ast.Expr) (ast.Expr, bool) {
	c, ok := unparen217(e).(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() || len(c.Args) != 1 {
		return nil, false
	}
	a, ok := c.Fun.(*ast.ArrayType)
	if !ok || a.Len != nil {
		return nil, false
	}
	b, ok := a.Elt.(*ast.Ident)
	return c.Args[0], ok && b.Name == "byte" && b.Obj == nil
}
func sourceValueEqual218(a, b ast.Expr, objects bool) bool {
	a, b = unparen217(a), unparen217(b)
	if x, ok := a.(*ast.Ident); ok {
		y, yes := b.(*ast.Ident)
		return yes && x.Name == y.Name && (!objects || x.Obj == y.Obj)
	}
	if x, ok := literalString(a); ok {
		y, yes := literalString(b)
		return yes && x == y
	}
	x, ok := byteConversion218(a)
	y, yes := byteConversion218(b)
	if !ok || !yes {
		return false
	}
	xi, xok := unparen217(x).(*ast.Ident)
	yi, yok := unparen217(y).(*ast.Ident)
	return xok && yok && xi.Name == yi.Name && (!objects || xi.Obj == yi.Obj)
}
func successCall218(stmt ast.Stmt, u *factUnit) (*ast.CallExpr, bool) {
	r, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil, false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	return c, ok && !c.Ellipsis.IsValid() && len(c.Args) == 1 && packageCall211(c, u, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Success")
}
func sdkGuardProof218(s Snapshot, f Finding, read bool) *SDKGuardProof218 {
	x, owner, ok := semanticOwner218(s, f)
	if !ok || !responseFunction218(owner) {
		return nil
	}
	stmts := owner.decl.Body.List
	n := len(stmts)
	if n < 2 || n > 64 {
		return nil
	}
	success, ok := successCall218(stmts[n-1], owner.unit)
	if !ok {
		return nil
	}
	guard, ok := stmts[n-2].(*ast.IfStmt)
	if !ok {
		return nil
	}
	var call *ast.CallExpr
	var errID *ast.Ident
	var value ast.Expr
	if !read {
		init, yes := guard.Init.(*ast.AssignStmt)
		if !yes || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
			return nil
		}
		errID, yes = init.Lhs[0].(*ast.Ident)
		if !yes || errID.Name == "_" || errID.Obj == nil || errID.Obj.Decl != init {
			return nil
		}
		call, yes = init.Rhs[0].(*ast.CallExpr)
		if !yes || len(call.Args) != 3 {
			return nil
		}
		value = call.Args[2]
	} else {
		if n < 3 || guard.Init != nil {
			return nil
		}
		init, yes := stmts[n-3].(*ast.AssignStmt)
		if !yes || init.Tok != token.DEFINE || len(init.Lhs) != 2 || len(init.Rhs) != 1 {
			return nil
		}
		id, yes := init.Lhs[0].(*ast.Ident)
		if !yes || id.Name == "_" || id.Obj == nil || id.Obj.Decl != init {
			return nil
		}
		value = id
		errID, yes = init.Lhs[1].(*ast.Ident)
		if !yes || errID.Name == "_" || errID.Obj == nil || errID.Obj.Decl != init || errID.Obj == id.Obj {
			return nil
		}
		call, yes = init.Rhs[0].(*ast.CallExpr)
		if !yes || len(call.Args) != 2 {
			return nil
		}
	}
	if call.Ellipsis.IsValid() || !strictErrorGuard218(guard, errID, owner.unit) {
		return nil
	}
	method := sdkCallName(call, owner.unit.imports)
	if !read && method != "PutState" && method != "PutStateByte" || read && method != "GetState" && method != "GetStateByte" {
		return nil
	}
	if !uniqueReachableSDKMethod218(x, owner, method) {
		return nil
	}
	for _, arg := range call.Args[:2] {
		if _, yes := literalString(arg); !yes {
			return nil
		}
	}
	returned := success.Args[0]
	if method == "PutState" || method == "GetState" {
		v, yes := byteConversion218(returned)
		if !yes || !sourceValueEqual218(v, value, true) {
			return nil
		}
	} else if !sourceValueEqual218(returned, value, true) {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" || ref.Methods[method] == "" {
		return nil
	}
	p := &SDKGuardProof218{SourceDigest: s.Digest, Function: owner.decl.Name.Name, Method: method, SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, FunctionEvidence: owner.unit.evidence(owner.decl), Call: owner.unit.evidence(call), Guard: owner.unit.evidence(guard), Success: owner.unit.evidence(stmts[n-1]), Required: "The shown SDK call returns error==nil before the source reaches this terminal sdk.Success return; all earlier statements must complete normally.", Scope: "Bounded canonical terminal SDK/error/Success control-flow necessity only. No prefix reachability, SDK outcome, application/commit/rollback, deployed behavior or complete finding/fix approval."}
	for a, path := range owner.unit.imports {
		if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			p.Aliases = append(p.Aliases, a)
		}
	}
	sort.Strings(p.Aliases)
	for _, e := range []Evidence{p.FunctionEvidence, p.Call, p.Guard, p.Success} {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	p.ID = "sg_" + Hash(JSON(p))[:32]
	return p
}

// A conventional bare method outcome must not silently bind to one of several
// same-method calls. Count repeated helper invocations, reject recursion and
// closures, and leave the larger language outside this finite proof.
func uniqueReachableSDKMethod218(x *flowIndex211, owner factFunction, method string) bool {
	active := map[*ast.FuncDecl]bool{}
	calls, steps := 0, 0
	valid := true
	var visit func(factFunction)
	visit = func(fn factFunction) {
		steps++
		if !valid || steps > 32 || active[fn.decl] {
			valid = false
			return
		}
		active[fn.decl] = true
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			if !valid {
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				valid = false
				return false
			}
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sdkCallName(c, fn.unit.imports) == method {
				calls++
				if calls > 1 {
					valid = false
					return false
				}
			}
			if id, ok := c.Fun.(*ast.Ident); ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) && len(x.functions[id.Name]) == 1 {
				visit(x.functions[id.Name][0])
			}
			return valid
		})
		active[fn.decl] = false
	}
	visit(owner)
	return valid && calls == 1
}

func proseCallMatches218(text string, p SDKGuardProof218) bool {
	expr, e := parser.ParseExpr(text)
	if e != nil {
		return false
	}
	c, ok := expr.(*ast.CallExpr)
	d := SourceSDKDependency216{SDKMethod: p.Method, SDKAliases: p.Aliases}
	if !ok || c.Ellipsis.IsValid() || !sourceWriteCallee217(c.Fun, d) {
		return false
	}
	if len(c.Args) == 0 {
		return true
	}
	expr, e = parser.ParseExpr(p.Call.Quote)
	if e != nil {
		return false
	}
	want, ok := expr.(*ast.CallExpr)
	if !ok || len(c.Args) != len(want.Args) {
		return false
	}
	for i := range c.Args {
		if !sourceValueEqual218(c.Args[i], want.Args[i], false) {
			return false
		}
	}
	return true
}
func normalizedSDKProse218(text string, p SDKGuardProof218) (string, bool) {
	if len(text) > 8192 {
		return "", false
	}
	out := []byte(text)
	at := 0
	for count := 0; at < len(text); count++ {
		loc := proseCallStart217.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		if count >= 32 {
			return "", false
		}
		start := at + loc[0]
		if start > 0 && asciiIdentifierByte217(text[start-1]) {
			at = start + 1
			continue
		}
		end, ok := proseCallEnd217(text, start)
		if !ok {
			maskProse217(out, start, len(out), "_")
			break
		}
		term := "_"
		if proseCallMatches218(text[start:end], p) {
			term = p.Method
		}
		maskProse217(out, start, end, term)
		at = end
	}
	text = string(out)
	needle := p.Method
	for at = 0; at < len(text); {
		i := strings.Index(text[at:], needle)
		if i < 0 {
			break
		}
		start := at + i
		end := start + len(needle)
		at = end
		if start > 0 && asciiIdentifierByte217(text[start-1]) || end < len(text) && asciiIdentifierByte217(text[end]) {
			continue
		}
		qualifier := dottedOutcomeQualifier207.FindStringIndex(text[:start])
		if qualifier == nil {
			continue
		}
		begin := qualifier[0]
		e, err := parser.ParseExpr(text[begin:end])
		term := "_"
		if err == nil && sourceWriteCallee217(e, SourceSDKDependency216{SDKMethod: p.Method, SDKAliases: p.Aliases}) {
			term = p.Method
		}
		maskProse217(out, begin, end, term)
	}
	return string(out), true
}
