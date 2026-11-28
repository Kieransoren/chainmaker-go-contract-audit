package audit

import (
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// Line numbers for the operation, condition and caller return refer to the
// binding's call file. Helper exits refer to its source-bound declaration.
type LocalErrorReturn struct {
	Operation     string `json:"operation"`
	OperationLine int    `json:"operation_line"`
	GuardLine     int    `json:"non_nil_check_line"`
	ReturnLine    int    `json:"branch_return_line"`
	HelperExits   []int  `json:"helper_sdk_error_return_lines"`
}

const localErrorReturnPrompt = " A checked_error_return identifies the operation whose error is tested and returned through the source-bound helper. Use the line numbers to verify that specific branch. Other operations, outer callers, invocation and transaction outcome require separate evidence."

func errorReturnImports(pkg packageSyntax, file parsed) (map[string]string, bool) {
	aliases := map[string]string{}
	for _, imp := range file.tree.Imports {
		name, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, false
		}
		alias := path.Base(name)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "." || aliases[alias] != "" {
			return nil, false
		}
		aliases[alias] = name
	}
	for _, p := range pkg.files {
		if p.tree.Scope.Lookup("nil") != nil {
			return nil, false
		}
		for alias := range aliases {
			if p.tree.Scope.Lookup(alias) != nil {
				return nil, false
			}
		}
	}
	return aliases, true
}

// Both forms immediately return the result of precisely this imported call:
// return helper(...) or x := helper(...); return x (or &x).
func returnedLocalHelper(block *ast.BlockStmt) *ast.CallExpr {
	if len(block.List) != 1 && len(block.List) != 2 {
		return nil
	}
	ret, ok := block.List[len(block.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	expr := ret.Results[0]
	if len(block.List) == 1 {
		call, _ := expr.(*ast.CallExpr)
		return call
	}
	assign, ok := block.List[0].(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil
	}
	if ptr, ok := expr.(*ast.UnaryExpr); ok && ptr.Op == token.AND {
		expr = ptr.X
	}
	id, ok := assign.Lhs[0].(*ast.Ident)
	used, ok2 := expr.(*ast.Ident)
	if !ok || !ok2 || id.Obj == nil || used.Obj != id.Obj {
		return nil
	}
	call, _ := assign.Rhs[0].(*ast.CallExpr)
	return call
}

func errorOperation(p parsed, call *ast.CallExpr, sdk *PackageSDKInterface, resultCount int) string {
	if call == nil || call.Ellipsis.IsValid() {
		return ""
	}
	symbol := p.symbol(call.Fun)
	if symbol == "encoding/json.Marshal" && len(call.Args) == 1 && resultCount == 2 {
		return symbol
	}
	if !strings.HasPrefix(symbol, "chainmaker.sdk.") || sdk == nil {
		return ""
	}
	method := strings.TrimPrefix(symbol, "chainmaker.sdk.")
	signature := sdk.Methods[method]
	if method == "Origin" && signature == "Origin() (string, error)" && len(call.Args) == 0 && resultCount == 2 {
		return symbol
	}
	arity := detectionKeys(method)
	if strings.HasPrefix(method, "PutState") {
		arity++
	}
	if !detectionWrite(method) || !strings.HasSuffix(signature, ") error") || len(call.Args) != arity || resultCount != 1 {
		return ""
	}
	return symbol
}

func localErrorBranches(p parsed, from packageSyntax, fn *ast.FuncDecl, sdk *PackageSDKInterface) map[*ast.CallExpr]LocalErrorReturn {
	if sdk == nil {
		return nil
	}
	var ok bool
	if p.imports, ok = errorReturnImports(from, p); !ok {
		return nil
	}
	branches := map[*ast.CallExpr]LocalErrorReturn{}
	var previous *ast.AssignStmt
	for _, stmt := range fn.Body.List {
		assign := previous
		previous, _ = stmt.(*ast.AssignStmt)
		guard, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if guard.Init != nil {
			assign, _ = guard.Init.(*ast.AssignStmt)
		}
		if assign == nil || len(assign.Rhs) != 1 || len(assign.Lhs) == 0 || (assign.Tok != token.ASSIGN && assign.Tok != token.DEFINE) {
			continue
		}
		result, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
		test, binary := guard.Cond.(*ast.BinaryExpr)
		if !ok || result.Obj == nil || result.Obj.Kind != ast.Var || result.Obj.Pos() < fn.Pos() || !binary || test.Op != token.NEQ {
			continue
		}
		checked, ok := test.X.(*ast.Ident)
		nilID, isID := test.Y.(*ast.Ident)
		if !ok || checked.Obj != result.Obj || !isID || nilID.Name != "nil" || nilID.Obj != nil {
			continue
		}
		op, _ := assign.Rhs[0].(*ast.CallExpr)
		name := errorOperation(p, op, sdk, len(assign.Lhs))
		helper := returnedLocalHelper(guard.Body)
		if name != "" && helper != nil {
			line := func(n ast.Node) int { return p.set.PositionFor(n.Pos(), false).Line }
			branches[helper] = LocalErrorReturn{Operation: name, OperationLine: line(op), GuardLine: line(test), ReturnLine: line(guard.Body.List[len(guard.Body.List)-1])}
		}
	}
	return branches
}

// This establishes what explicit normal return expressions say. It does not
// assert that the call completes, that the caller is reachable or that a
// response causes any particular ledger effect.
func helperErrorExits(pkg packageSyntax, f selectedLocalFunc) []int {
	p := f.file
	var ok bool
	if p.imports, ok = errorReturnImports(pkg, p); !ok {
		return nil
	}
	results := f.decl.Type.Results
	if results == nil || len(results.List) != 1 || len(results.List[0].Names) != 0 ||
		p.symbol(results.List[0].Type) != storeRoleSDK+"/pb/protogo.Response" {
		return nil
	}
	var lines []int
	valid := true
	ast.Inspect(f.decl.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.DeferStmt:
			valid = false
		case *ast.ReturnStmt:
			if len(n.Results) != 1 {
				valid = false
				return false
			}
			call, ok := n.Results[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() || p.symbol(call.Fun) != storeRoleSDK+"/sdk.Error" {
				valid = false
				return false
			}
			lines = append(lines, p.set.PositionFor(n.Pos(), false).Line)
		}
		return valid
	})
	if !valid {
		return nil
	}
	return lines
}
