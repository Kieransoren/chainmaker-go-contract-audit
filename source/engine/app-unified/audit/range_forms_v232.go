package audit

import (
	"go/ast"
	"go/token"
	"math"
	"math/big"
)

// A pure constant or signed constant within int64; no execution, identifiers,
// arbitrary arithmetic, dynamic bounds, calls or unsigned reinterpretation.
func rangeLiteral232(e ast.Expr) (int64, bool) {
	sign := 1
	switch x := unparen217(e).(type) {
	case *ast.UnaryExpr:
		if x.Op != token.ADD && x.Op != token.SUB {
			return 0, false
		}
		if x.Op == token.SUB {
			sign = -1
		}
		e = x.X
	}
	x, ok := unparen217(e).(*ast.BasicLit)
	if !ok || x.Kind != token.INT {
		return 0, false
	}
	v, ok := new(big.Int).SetString(x.Value, 0)
	if !ok {
		return 0, false
	}
	if sign < 0 {
		v.Neg(v)
	}
	return v.Int64(), v.IsInt64()
}

// Normalize one pure comparison to a lower or upper inclusive continuation bound.
func rangeComparison232(e ast.Expr, id *ast.Ident) (string, int64, bool) {
	return rangeComparisonWithConstant(e, id, rangeLiteral232)
}

func rangeComparisonWithConstant(e ast.Expr, id *ast.Ident, constant func(ast.Expr) (int64, bool)) (string, int64, bool) {
	b, ok := unparen217(e).(*ast.BinaryExpr)
	if !ok || id == nil || id.Obj == nil {
		return "", 0, false
	}
	op := b.Op
	left, lok := unparen217(b.X).(*ast.Ident)
	right, rok := unparen217(b.Y).(*ast.Ident)
	literal := b.Y
	same := func(x *ast.Ident) bool { return x != nil && x.Obj == id.Obj && x.Name == id.Name }
	if lok && same(left) {
	} else if rok && same(right) {
		literal = b.X
		switch op {
		case token.LSS:
			op = token.GTR
		case token.GTR:
			op = token.LSS
		case token.LEQ:
			op = token.GEQ
		case token.GEQ:
			op = token.LEQ
		default:
			return "", 0, false
		}
	} else {
		return "", 0, false
	}
	value, ok := constant(literal)
	if !ok {
		return "", 0, false
	}
	switch op {
	case token.LSS:
		return "lower", value, true
	case token.LEQ:
		if value == math.MaxInt64 {
			return "", 0, false
		}
		return "lower", value + 1, true
	case token.GTR:
		return "upper", value, true
	case token.GEQ:
		if value == math.MinInt64 {
			return "", 0, false
		}
		return "upper", value - 1, true
	}
	return "", 0, false
}
func rangeGuard232(stmt ast.Stmt, id *ast.Ident, imports map[string]string) (int64, int64, bool) {
	if lo, hi, ok := rangeGuard(stmt, id, imports); ok {
		return lo, hi, true
	}
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || !returnsSDKError(g.Body, imports) {
		return 0, 0, false
	}
	b, ok := unparen217(g.Cond).(*ast.BinaryExpr)
	if !ok || b.Op != token.LOR {
		return 0, 0, false
	}
	a, av, aok := rangeComparison232(b.X, id)
	z, zv, zok := rangeComparison232(b.Y, id)
	if !aok || !zok || a == z {
		return 0, 0, false
	}
	lo, hi := av, zv
	if a == "upper" {
		lo, hi = zv, av
	}
	return lo, hi, lo <= hi
}
