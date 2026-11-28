package audit

import (
	"go/ast"
	"go/token"
)

func ordinaryStringErrorResult(fn *ast.FuncDecl) bool {
	results := fn.Type.Results
	if results == nil || len(results.List) != 2 {
		return false
	}
	a, b := results.List[0], results.List[1]
	return len(a.Names) == 0 && len(b.Names) == 0 &&
		namedBuiltinR03(a.Type, "string") && namedBuiltinR03(b.Type, "error")
}

func ordinaryNumericReturn(guard *ast.IfStmt) *ast.ReturnStmt {
	if guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	r, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 2 {
		return nil
	}
	zero, ok := r.Results[0].(*ast.BasicLit)
	if !ok || zero.Kind != token.STRING || zero.Value != `""` {
		return nil
	}
	return r
}

func ordinaryParseReject(stmt *ast.IfStmt, errID *ast.Ident) bool {
	r := ordinaryNumericReturn(stmt)
	b, ok := stmt.Cond.(*ast.BinaryExpr)
	return ok && r != nil && b.Op == token.NEQ && sameID211(b.X, errID) &&
		namedBuiltinR03(b.Y, "nil") && sameID211(r.Results[1], errID)
}

func ordinaryNumericRange(stmt ast.Stmt, id *ast.Ident, unit *factUnit) (int64, int64, bool) {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok {
		return 0, 0, false
	}
	r := ordinaryNumericReturn(guard)
	if r == nil {
		return 0, 0, false
	}
	constructor, ok := r.Results[1].(*ast.CallExpr)
	if !ok || len(constructor.Args) != 1 || !packageCall211(constructor, unit, "errors", "New") {
		return 0, 0, false
	}
	msg, ok := constructor.Args[0].(*ast.BasicLit)
	if !ok || msg.Kind != token.STRING {
		return 0, 0, false
	}
	scope, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || scope.Op != token.LOR {
		return 0, 0, false
	}
	lower, a := scope.X.(*ast.BinaryExpr)
	upper, b := scope.Y.(*ast.BinaryExpr)
	if !a || !b || lower.Op != token.LSS || upper.Op != token.GTR ||
		!sameID211(lower.X, id) || !sameID211(upper.X, id) {
		return 0, 0, false
	}
	lo, a := numericLiteral(lower.Y)
	hi, b := numericLiteral(upper.Y)
	return lo, hi, a && b && lo <= hi
}
