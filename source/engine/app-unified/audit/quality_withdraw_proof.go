package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const HostWithdrawalProofVersion = "closed-narrowing-withdrawal/1.0"

// Complete only an omitted withdrawal witness, never a positive risk assertion.
// This is a deliberately closed language: one raw string parameter; checked
// ParseInt; matching declared range; narrowing; decimal encoding; one checked
// constant-key write helper returning that same value. Extra statements/calls,
// ambiguous policies, dynamic keys or SDK versions make the proof unavailable.
// The raw model proposal remains unchanged and host evidence has a separate actor.
func hostSafeWithdrawalWitness(s Snapshot, f Finding) []EvidenceClaim {
	if f.Category != "CM-G05" || len(s.Policy.Numeric) != 1 || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	var trace *NumericTrace
	for _, n := range factsFor(s).Numeric {
		n := n
		if factOverlaps(n.Evidence, f.Evidence) {
			if trace != nil {
				return nil
			}
			trace = &n
		}
	}
	if trace == nil || !trace.RangeBeforeNarrow {
		return nil
	}
	low := -(int64(1) << uint(trace.Bits-1))
	high := (int64(1) << uint(trace.Bits-1)) - 1
	if trace.Min < low || trace.Max > high {
		return nil
	}
	for _, r := range s.Policy.Numeric {
		if r.Min != trace.Min || r.Max != trace.Max {
			return nil
		}
	}
	functions := map[string][]factFunction{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			return nil
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		for _, d := range tree.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				functions[fn.Name.Name] = append(functions[fn.Name.Name], factFunction{u, fn})
			}
		}
	}
	targets := functions[trace.Function]
	if len(targets) != 1 {
		return nil
	}
	fn, u := targets[0].decl, targets[0].unit
	if len(fn.Body.List) != 5 || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return nil
	}
	param := fn.Type.Params.List[0].Names[0]
	a, ok := fn.Body.List[0].(*ast.AssignStmt)
	if !ok || len(a.Rhs) != 1 {
		return nil
	}
	parse, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || len(parse.Args) == 0 {
		return nil
	}
	raw, ok := parse.Args[0].(*ast.Ident)
	if !ok || raw.Obj != param.Obj {
		return nil
	}
	conv, ok := fn.Body.List[3].(*ast.AssignStmt)
	if !ok || len(conv.Lhs) != 1 {
		return nil
	}
	narrow, ok := conv.Lhs[0].(*ast.Ident)
	if !ok {
		return nil
	}
	ret, ok := fn.Body.List[4].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	write, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(write.Args) != 1 {
		return nil
	}
	helper, ok := write.Fun.(*ast.Ident)
	if !ok || (helper.Obj != nil && helper.Obj.Kind != ast.Fun) {
		return nil
	}
	format, ok := write.Args[0].(*ast.CallExpr)
	if !ok || len(format.Args) != 2 {
		return nil
	}
	sel, ok := format.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "FormatInt" {
		return nil
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Obj != nil || u.imports[pkg.Name] != "strconv" {
		return nil
	}
	base, bok := numericLiteral(format.Args[1])
	if !bok || base != 10 {
		return nil
	}
	wide, ok := format.Args[0].(*ast.CallExpr)
	if !ok || len(wide.Args) != 1 {
		return nil
	}
	typ, ok := wide.Fun.(*ast.Ident)
	if !ok || typ.Obj != nil || typ.Name != "int64" {
		return nil
	}
	value, ok := wide.Args[0].(*ast.Ident)
	if !ok || value.Obj != narrow.Obj {
		return nil
	}
	helps := functions[helper.Name]
	if len(helps) != 1 {
		return nil
	}
	h, hu := helps[0].decl, helps[0].unit
	if len(h.Body.List) != 2 || len(h.Type.Params.List) != 1 || len(h.Type.Params.List[0].Names) != 1 {
		return nil
	}
	v := h.Type.Params.List[0].Names[0]
	guard, ok := h.Body.List[0].(*ast.IfStmt)
	if !ok {
		return nil
	}
	assign, ok := guard.Init.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil
	}
	errID, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || !errorReject(guard, errID, hu.imports) {
		return nil
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok || sdkCallName(call, hu.imports) != "PutState" || len(call.Args) != 3 {
		return nil
	}
	for _, arg := range call.Args[:2] {
		if _, ok := literalString(arg); !ok {
			return nil
		}
	}
	stored, ok := call.Args[2].(*ast.Ident)
	if !ok || stored.Obj != v.Obj {
		return nil
	}
	success, ok := h.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(success.Results) != 1 {
		return nil
	}
	response, ok := success.Results[0].(*ast.CallExpr)
	if !ok || len(response.Args) != 1 {
		return nil
	}
	api, ok := response.Fun.(*ast.SelectorExpr)
	if !ok || api.Sel.Name != "Success" {
		return nil
	}
	sp, ok := api.X.(*ast.Ident)
	if !ok || sp.Obj != nil || hu.imports[sp.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
		return nil
	}
	bytes, ok := response.Args[0].(*ast.CallExpr)
	if !ok || len(bytes.Args) != 1 {
		return nil
	}
	arr, ok := bytes.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return nil
	}
	elt, ok := arr.Elt.(*ast.Ident)
	if !ok || elt.Name != "byte" || elt.Obj != nil {
		return nil
	}
	returned, ok := bytes.Args[0].(*ast.Ident)
	if !ok || returned.Obj != v.Obj {
		return nil
	}
	return []EvidenceClaim{{FactID: trace.ID, Kind: "safe_narrowing_range"}}
}
