package audit

import (
	"go/ast"
	"go/token"
)

const ClosedFlowPolicy212 = "closed-source-value-flow/1.1"

func closedFlowPolicy212(s Snapshot) string {
	if s.legacyClosedBindings212 {
		return ClosedFlowPolicy211
	}
	if s.sourceFixes217 {
		return ClosedFlowPolicy217
	}
	return ClosedFlowPolicy212
}

// These checks describe the admitted closed grammar, not whole-program typing.
func closedCallShape212(fn *ast.FuncDecl) bool {
	valid := true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && c.Ellipsis.IsValid() {
			valid = false
		}
		return valid
	})
	return valid
}

func newLocalBinding212(id *ast.Ident, stmt *ast.AssignStmt, param *ast.Ident) bool {
	return id != nil && id.Name != "_" && id.Obj != nil && id.Obj.Kind == ast.Var && id.Obj.Decl == stmt && param != nil && id.Name != param.Name && id.Obj != param.Obj
}

func durableCallerBindings212(f factFunction, param, value *ast.Ident, assignment *ast.AssignStmt, guard *ast.IfStmt, init *ast.AssignStmt, errID *ast.Ident) bool {
	if !closedCallShape212(f.decl) || !newLocalBinding212(value, assignment, param) || init.Tok != token.DEFINE || !newLocalBinding212(errID, init, param) || errID.Name == value.Name || errID.Obj == value.Obj {
		return false
	}
	results := f.decl.Type.Results
	if results == nil || len(results.List) != 1 || len(results.List[0].Names) != 0 {
		return false
	}
	typ, ok := results.List[0].Type.(*ast.SelectorExpr)
	if !ok || typ.Sel.Name != "Response" {
		return false
	}
	pkg, ok := typ.X.(*ast.Ident)
	if !ok || pkg.Obj != nil || f.unit.imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo" {
		return false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !packageCall211(call, f.unit, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error") {
		return false
	}
	message, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(message.Args) != 0 {
		return false
	}
	method, ok := message.Fun.(*ast.SelectorExpr)
	return ok && method.Sel.Name == "Error" && sameID211(method.X, errID)
}
