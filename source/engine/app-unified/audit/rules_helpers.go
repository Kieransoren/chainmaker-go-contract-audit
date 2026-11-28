package audit

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

type ruleFunction struct {
	p  parsed
	fn *ast.FuncDecl
}
type ruleIndex struct {
	globals   map[*ast.Object]bool
	functions map[string]ruleFunction
}

// Only package variable bindings are resolved here. Imports and local objects are untouched.
func indexRules(files []parsed) {
	index := &ruleIndex{globals: map[*ast.Object]bool{}, functions: map[string]ruleFunction{}}
	names := map[string]*ast.Object{}
	for i := range files {
		files[i].index = index
	}
	for _, p := range files {
		for _, d := range p.tree.Decls {
			switch decl := d.(type) {
			case *ast.GenDecl:
				if decl.Tok != token.VAR {
					continue
				}
				for _, spec := range decl.Specs {
					for _, id := range spec.(*ast.ValueSpec).Names {
						if id.Obj != nil {
							names[p.tree.Name.Name+"."+id.Name] = id.Obj
							index.globals[id.Obj] = true
						}
					}
				}
			case *ast.FuncDecl:
				key := p.tree.Name.Name + "." + decl.Name.Name
				if decl.Recv != nil {
					key = p.tree.Name.Name + "." + receiverType(decl) + "." + decl.Name.Name
				}
				index.functions[key] = ruleFunction{p, decl}
			}
		}
	}
	for _, p := range files {
		for _, id := range p.tree.Unresolved {
			if id.Obj == nil && p.imports[id.Name] == "" {
				id.Obj = names[p.tree.Name.Name+"."+id.Name]
			}
		}
	}
}

func receiverType(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func (p parsed) stableSourceAlias(id *ast.Ident) string {
	if id.Obj == nil {
		return ""
	}
	a, ok := id.Obj.Decl.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return ""
	}
	selector, ok := a.Rhs[0].(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	sym := p.symbol(selector)
	if sym != "time.Now" && sym != "time.Since" && !strings.HasPrefix(sym, "math/rand.") && sym != "crypto/rand.Read" && sym != "crypto/rand.Int" {
		return ""
	}
	stable := true
	ast.Inspect(p.tree, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x != a {
				for _, lhs := range x.Lhs {
					if target, ok := lhs.(*ast.Ident); ok && target.Obj == id.Obj {
						stable = false
					}
				}
			}
		case *ast.UnaryExpr:
			if target, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && target.Obj == id.Obj {
				stable = false
			}
		}
		return stable
	})
	if stable {
		return sym
	}
	return ""
}

func (p parsed) guardDefinition(caller *ast.FuncDecl, expr ast.Expr) (ruleFunction, bool) {
	if p.index == nil {
		return ruleFunction{}, false
	}
	key := p.tree.Name.Name + "."
	switch f := expr.(type) {
	case *ast.Ident:
		if f.Obj != nil && f.Obj.Kind != ast.Fun {
			return ruleFunction{}, false
		}
		key += f.Name
	case *ast.SelectorExpr:
		if caller == nil || receiverType(caller) == "" || len(caller.Recv.List[0].Names) != 1 {
			return ruleFunction{}, false
		}
		recv := caller.Recv.List[0].Names[0]
		id, ok := f.X.(*ast.Ident)
		if !ok || id.Obj != recv.Obj || id.Name != recv.Name {
			return ruleFunction{}, false
		}
		key += receiverType(caller) + "." + f.Sel.Name
	default:
		return ruleFunction{}, false
	}
	info, ok := p.index.functions[key]
	return info, ok
}

func (p parsed) matchesGuard(caller *ast.FuncDecl, expr ast.Expr, name string) bool {
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name == name && (id.Obj == nil || id.Obj.Kind == ast.Fun)
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
		_, found := p.guardDefinition(caller, expr)
		return found
	}
	return false
}

func (p parsed) singleReturnReadOnlyHelper(call *ast.CallExpr, depth int) bool {
	info, ok := p.guardDefinition(nil, call.Fun)
	if !ok || len(call.Args) != 0 || info.fn.Body == nil || len(info.fn.Body.List) != 1 || (info.fn.Type.Params != nil && len(info.fn.Type.Params.List) != 0) {
		return false
	}
	ret, ok := info.fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return false
	}
	for _, expr := range ret.Results {
		if !readOnlyExpressionDepth(info.p, expr, depth+1) {
			return false
		}
	}
	return true
}

func nilLiteral(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil" && id.Obj == nil
}
func argumentDerived(p parsed, e ast.Expr, depth int) bool {
	if depth > 4 {
		return false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return argumentDerived(p, x.X, depth+1)
	case *ast.IndexExpr:
		return argumentDerived(p, x.X, depth+1)
	case *ast.CallExpr:
		if p.symbol(x.Fun) == "chainmaker.sdk.GetArgs" {
			return len(x.Args) == 0
		}
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" && id.Obj == nil && len(x.Args) == 1 {
			return argumentDerived(p, x.Args[0], depth+1)
		}
	case *ast.Ident:
		if x.Obj != nil {
			if a, ok := x.Obj.Decl.(*ast.AssignStmt); ok && len(a.Rhs) == 1 {
				return argumentDerived(p, a.Rhs[0], depth+1)
			}
		}
	}
	return false
}

// This detects two narrow counterexamples, not general authorization correctness.
func obviousFakeGuard(info ruleFunction) bool {
	fn := info.fn
	p := info.p
	if fn.Body == nil {
		return false
	}
	if len(fn.Body.List) == 1 {
		if ret, ok := fn.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 && nilLiteral(ret.Results[0]) {
			return true
		}
	}
	allowed, comparison := true, false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			sym := p.symbol(call.Fun)
			builtin := false
			if id, ok := call.Fun.(*ast.Ident); ok && id.Obj == nil {
				builtin = id.Name == "string" || id.Name == "len"
			}
			if !builtin && sym != "chainmaker.sdk.GetArgs" && sym != "fmt.Errorf" {
				allowed = false
			}
		}
		if b, ok := n.(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) && argumentDerived(p, b.X, 0) && argumentDerived(p, b.Y, 0) {
			comparison = true
		}
		return true
	})
	return allowed && comparison
}

type ruleSpan struct{ start, end token.Pos }

func (s ruleSpan) Pos() token.Pos { return s.start }
func (s ruleSpan) End() token.Pos { return s.end }
func adjacentDiscardedErrors(p parsed, fn *ast.FuncDecl, r *ScanResult) {
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i := 0; i+1 < len(block.List); i++ {
			a, ok := block.List[i].(*ast.AssignStmt)
			if !ok || len(a.Rhs) != 1 || len(a.Lhs) == 0 {
				continue
			}
			call, ok := a.Rhs[0].(*ast.CallExpr)
			if !ok || !sdkError(p.symbol(call.Fun)) {
				continue
			}
			errID, ok := a.Lhs[len(a.Lhs)-1].(*ast.Ident)
			if !ok || errID.Name == "_" || errID.Obj == nil {
				continue
			}
			discard, ok := block.List[i+1].(*ast.AssignStmt)
			if !ok || len(discard.Lhs) != 1 || len(discard.Rhs) != 1 {
				continue
			}
			blank, bok := discard.Lhs[0].(*ast.Ident)
			value, vok := discard.Rhs[0].(*ast.Ident)
			if !bok || blank.Name != "_" || !vok || value.Obj != errID.Obj {
				continue
			}
			laterRead := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Obj == errID.Obj && (id.Pos() < a.Pos() || id.Pos() >= discard.End()) {
					laterRead = true
				}
				return true
			})
			if !laterRead {
				p.add(r, fn, ruleSpan{a.Pos(), discard.End()}, "CM-G04", "状态错误接收后直接丢弃", "Medium", "EXACT", p.symbol(call.Fun)+" error only assigned to blank", "错误变量接收后仅被显式赋给空标识符，未发现后续读取。", "只识别相邻赋值且没有后续同对象引用；不是通用控制流证明。", "接收错误后检查并返回失败，不以空标识符替代处理。")
			}
		}
		return true
	})
}

func sameNumeric(e ast.Expr, value *ast.Ident) bool {
	if par, ok := e.(*ast.ParenExpr); ok {
		return sameNumeric(par.X, value)
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Obj != nil && id.Obj == value.Obj && id.Name == value.Name
}
func numericConstant(e ast.Expr) (int64, bool) {
	if par, ok := e.(*ast.ParenExpr); ok {
		return numericConstant(par.X)
	}
	text := ""
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.INT {
			return 0, false
		}
		text = x.Value
	case *ast.UnaryExpr:
		lit, ok := x.X.(*ast.BasicLit)
		if !ok || lit.Kind != token.INT || (x.Op != token.SUB && x.Op != token.ADD) {
			return 0, false
		}
		text = x.Op.String() + lit.Value
	}
	v, err := strconv.ParseInt(text, 0, 64)
	return v, err == nil
}

type rejectMask struct{ low, high, nan bool }

func rejectCondition(p parsed, e ast.Expr, value *ast.Ident, bounds Range) rejectMask {
	if par, ok := e.(*ast.ParenExpr); ok {
		return rejectCondition(p, par.X, value, bounds)
	}
	if call, ok := e.(*ast.CallExpr); ok && p.symbol(call.Fun) == "math.IsNaN" && len(call.Args) == 1 && sameNumeric(call.Args[0], value) {
		return rejectMask{nan: true}
	}
	b, ok := e.(*ast.BinaryExpr)
	if !ok {
		return rejectMask{}
	}
	if b.Op == token.LOR || b.Op == token.LAND {
		a, c := rejectCondition(p, b.X, value, bounds), rejectCondition(p, b.Y, value, bounds)
		if b.Op == token.LOR {
			return rejectMask{a.low || c.low, a.high || c.high, a.nan || c.nan}
		}
		return rejectMask{a.low && c.low, a.high && c.high, a.nan && c.nan}
	}
	if b.Op == token.NEQ && sameNumeric(b.X, value) && sameNumeric(b.Y, value) {
		return rejectMask{nan: true}
	}
	op := b.Op
	constant := b.Y
	if !sameNumeric(b.X, value) {
		if !sameNumeric(b.Y, value) {
			return rejectMask{}
		}
		constant = b.X
		if op == token.LSS {
			op = token.GTR
		} else if op == token.GTR {
			op = token.LSS
		} else {
			return rejectMask{}
		}
	}
	n, ok := numericConstant(constant)
	if !ok {
		return rejectMask{}
	}
	return rejectMask{low: op == token.LSS && n == bounds.Min, high: op == token.GTR && n == bounds.Max}
}

func numericPure(p parsed, e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident, *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return numericPure(p, x.X)
	case *ast.UnaryExpr:
		return x.Op != token.AND && x.Op != token.ARROW && numericPure(p, x.X)
	case *ast.BinaryExpr:
		return numericPure(p, x.X) && numericPure(p, x.Y)
	case *ast.IndexExpr:
		return numericPure(p, x.X) && numericPure(p, x.Index)
	case *ast.SelectorExpr:
		return numericPure(p, x.X)
	case *ast.CallExpr:
		sym := p.symbol(x.Fun)
		allowed := map[string]bool{"math.IsNaN": true, "math.IsInf": true, "strconv.Itoa": true, "strconv.FormatInt": true, "strconv.FormatUint": true, "strconv.FormatFloat": true, "fmt.Errorf": true, "errors.New": true, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error": true, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Success": true}[sym]
		if id, ok := x.Fun.(*ast.Ident); ok && id.Obj == nil {
			allowed = map[string]bool{"string": true, "int": true, "int64": true, "uint64": true, "byte": true, "float64": true, "len": true}[id.Name]
		}
		if array, ok := x.Fun.(*ast.ArrayType); ok && array.Len == nil {
			if id, ok := array.Elt.(*ast.Ident); ok && id.Name == "byte" && id.Obj == nil {
				allowed = true
			}
		}
		if !allowed {
			return false
		}
		for _, arg := range x.Args {
			if !numericPure(p, arg) {
				return false
			}
		}
		return true
	}
	return false
}
func numericErrorGuard(p parsed, s *ast.IfStmt, errID *ast.Ident) bool {
	if s.Init != nil || s.Else != nil || len(s.Body.List) != 1 {
		return false
	}
	b, ok := s.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ || !sameNumeric(b.X, errID) || !nilLiteral(b.Y) {
		return false
	}
	ret, ok := s.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	if sameNumeric(ret.Results[0], errID) {
		return true
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || p.symbol(call.Fun) != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error" {
		return false
	}
	inner, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(inner.Args) != 0 {
		return false
	}
	sel, ok := inner.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Error" && sameNumeric(sel.X, errID)
}
func numericRejection(p parsed, s *ast.IfStmt) bool {
	if s.Init != nil || s.Else != nil || len(s.Body.List) != 1 || !numericPure(p, s.Cond) {
		return false
	}
	ret, ok := s.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !numericPure(p, call) {
		return false
	}
	sym := p.symbol(call.Fun)
	return sym == "fmt.Errorf" || sym == "errors.New" || sym == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error"
}

func orderedNumericGuards(p parsed, fn *ast.FuncDecl, assignment *ast.AssignStmt, value, errID *ast.Ident, bounds Range, floating bool) bool {
	if value.Name == "_" || value.Obj == nil || errID.Obj == nil {
		return false
	}
	if floating && (bounds.Min < -(1<<53) || bounds.Max > 1<<53) {
		return false
	}
	start := -1
	for i, s := range fn.Body.List {
		if s == assignment {
			start = i
			break
		}
	}
	if start < 0 {
		return false
	}
	mask := rejectMask{}
	errorChecked := false
	complete := func() bool { return errorChecked && mask.low && mask.high && (!floating || mask.nan) }
	for _, statement := range fn.Body.List[start+1:] {
		if s, ok := statement.(*ast.IfStmt); ok {
			if numericErrorGuard(p, s, errID) {
				errorChecked = true
				continue
			}
			if !numericRejection(p, s) {
				return false
			}
			m := rejectCondition(p, s.Cond, value, bounds)
			mask.low = mask.low || m.low
			mask.high = mask.high || m.high
			mask.nan = mask.nan || m.nan
			continue
		}
		writes := false
		safeWrite := true
		ast.Inspect(statement, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok && sdkWrite(p.symbol(call.Fun)) {
				writes = true
				for _, arg := range call.Args {
					safeWrite = safeWrite && numericPure(p, arg)
				}
			}
			return true
		})
		if writes {
			return complete() && safeWrite
		}
		if ret, ok := statement.(*ast.ReturnStmt); ok {
			for _, expr := range ret.Results {
				if !numericPure(p, expr) {
					return false
				}
			}
			return complete()
		}
		if !readOnlyPreparation(p, statement) {
			return false
		}
	}
	return complete()
}
