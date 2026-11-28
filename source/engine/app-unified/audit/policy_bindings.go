package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
)

func bindProtectedMethods(files []parsed, policy Policy, constants map[Evidence]LocalConstantBinding) (Policy, []Diagnostic) {
	functions := make(map[string]bool)
	for _, file := range files {
		for _, decl := range file.tree.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				functions[fn.Name.Name] = true
			}
		}
	}
	routes := make(map[string]*ast.FuncDecl)
	forEachDetectionRoute(files, constants, func(router ruleFunction, entry string, call *ast.CallExpr, _ LocalConstantBinding) {
		target, ok := router.p.guardDefinition(router.fn, call.Fun)
		if !ok {
			return
		}
		if old, exists := routes[entry]; exists && old != target.fn {
			routes[entry] = nil
			return
		}
		routes[entry] = target.fn
	})

	var delegated map[string]delegatedCase
	if storeRolePackageStable(files) {
		delegated = findDelegatedMethodCases(files)
	}

	names := make([]string, 0, len(policy.Protected))
	for name := range policy.Protected {
		names = append(names, name)
	}
	sort.Strings(names)
	bound := make(map[string]string, len(names))
	var diagnostics []Diagnostic
	// An internal name has priority. Conflicting aliases never replace it.
	for _, name := range names {
		guard := policy.Protected[name]
		_, structured := parseStoreMapRole(guard)
		_, delegatedRoute := delegated[name]
		if functions[name] || structured || delegatedRoute {
			bound[name] = guard
		}
	}
	for _, name := range names {
		if _, alreadyBound := bound[name]; alreadyBound {
			continue
		}
		target := routes[name]
		if target == nil {
			diagnostics = append(diagnostics, Diagnostic{"policy", "PROTECTED_METHOD_UNBOUND",
				fmt.Sprintf("保护策略 %q 无法唯一绑定到源码。请核对内部 Go 方法名或 InvokeContract 路由。", name)})
			continue
		}
		internal := target.Name.Name
		guard := policy.Protected[name]
		if existing, found := bound[internal]; found && existing != guard {
			diagnostics = append(diagnostics, Diagnostic{"policy", "PROTECTED_METHOD_CONFLICT",
				fmt.Sprintf("路由 %q 与内部方法 %q 的鉴权声明冲突。", name, internal)})
			continue
		}
		bound[internal] = guard
	}
	policy.Protected = bound
	return policy, diagnostics
}

func readOnlyRejection(p parsed, branch *ast.IfStmt, pendingError *ast.Ident) bool {
	if branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 ||
		!readOnlyCondition(p, branch.Cond, 0) {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || p.symbol(call.Fun) != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error" {
		return false
	}
	if numericPure(p, call.Args[0]) {
		return true
	}
	if pendingError == nil {
		return false
	}
	// Error construction on the terminating branch may include the just
	// returned SDK error's message. No other method calls are admitted.
	binary, ok := call.Args[0].(*ast.BinaryExpr)
	if !ok || binary.Op != token.ADD || !numericPure(p, binary.X) {
		return false
	}
	issue, ok := binary.Y.(*ast.CallExpr)
	if !ok || len(issue.Args) != 0 {
		return false
	}
	sel, ok := issue.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Error" && sameID211(sel.X, pendingError)
}

func readOnlyCondition(p parsed, e ast.Expr, depth int) bool {
	if depth == 8 {
		return false
	}
	binary, ok := unparen217(e).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	switch binary.Op {
	case token.LAND, token.LOR:
		return readOnlyCondition(p, binary.X, depth+1) && readOnlyCondition(p, binary.Y, depth+1)
	case token.EQL, token.NEQ:
		return (numericPure(p, binary.X) || pathStringTransform(p, binary.X, 0, true)) &&
			(numericPure(p, binary.Y) || pathStringTransform(p, binary.Y, 0, true))
	}
	return false
}

func readOnlyCallPayload(p parsed, e ast.Expr) bool {
	value, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	typ, ok := value.Type.(*ast.MapType)
	if !ok {
		return false
	}
	key, ok := typ.Key.(*ast.Ident)
	items, isSlice := typ.Value.(*ast.ArrayType)
	if !ok || key.Name != "string" || key.Obj != nil || !isSlice || items.Len != nil {
		return false
	}
	item, ok := items.Elt.(*ast.Ident)
	if !ok || item.Name != "byte" || item.Obj != nil {
		return false
	}
	for _, raw := range value.Elts {
		pair, ok := raw.(*ast.KeyValueExpr)
		if !ok || !numericPure(p, pair.Key) || !numericPure(p, pair.Value) {
			return false
		}
	}
	return true
}

func explicitPathKey(expr ast.Expr) detectionValue {
	id, ok := unparen217(expr).(*ast.Ident)
	if !ok || id.Obj == nil || id.Obj.Kind != ast.Con {
		return detectionValue{}
	}
	declaration, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok || len(declaration.Names) != 1 || len(declaration.Values) != 1 {
		return detectionValue{}
	}
	return detectionString(declaration.Values[0], nil)
}
