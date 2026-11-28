package audit

import (
	"go/ast"
	"go/token"
)

func delegatedHandler(pkg packageSyntax, entry delegatedCase, contextType string, context *ast.Ident) (selectedLocalFunc, string, *ast.CallExpr) {
	ctor, variables := delegatedAssignedCall(entry.owner.fn.Body.List[0], 1)
	if ctor == nil || len(ctor.Args) != 1 || !sameID211(ctor.Args[0], context) ||
		!stableConstructorUse(entry.owner.fn, variables[0]) {
		return selectedLocalFunc{}, "", nil
	}
	create := delegatedFreeFunction(pkg, entry.owner.p, ctor)
	if create.decl == nil {
		return selectedLocalFunc{}, "", nil
	}
	typ := localConcretePointer(pkg, create.decl)
	field, param, _ := boundConstructorField(create, typ)
	if field == "" || param != contextType {
		return selectedLocalFunc{}, "", nil
	}
	contextDecl := structField(pkg, typ, field).decl
	if contextDecl == nil {
		return selectedLocalFunc{}, "", nil
	}
	contextName, ok := contextDecl.Type.(*ast.Ident)
	if !ok || contextName.Name != param {
		return selectedLocalFunc{}, "", nil
	}
	var calls []*ast.CallExpr
	ast.Inspect(entry.clause, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FuncLit, *ast.GoStmt, *ast.DeferStmt:
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if ok {
			if selector, ok := call.Fun.(*ast.SelectorExpr); ok && sameID211(selector.X, variables[0]) {
				calls = append(calls, call)
			}
		}
		return true
	})
	if len(calls) != 1 || calls[0].Ellipsis.IsValid() {
		return selectedLocalFunc{}, "", nil
	}
	method := localNamedFunction(pkg, calls[0].Fun.(*ast.SelectorExpr).Sel.Name, typ)
	if method.decl == nil || method.decl.Type.Params.NumFields() != len(calls[0].Args) {
		return selectedLocalFunc{}, "", nil
	}
	return method, field, calls[0]
}

func delegatedReceiverField(expression ast.Expr, receiver *ast.Ident, field string) bool {
	for expression != nil {
		sel, ok := expression.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if sameID211(sel.X, receiver) {
			return sel.Sel.Name == field
		}
		expression = sel.X
	}
	return false
}

func directDelegatedContext(expression ast.Expr, receiver *ast.Ident, field string) bool {
	sel, ok := expression.(*ast.SelectorExpr)
	return ok && sameID211(sel.X, receiver) && sel.Sel.Name == field
}

// A receiver created from one context must remain owned by the source path.
// Forbid escaping it, replacing the context, or taking its address.
func stableDelegatedReceiver(pkg packageSyntax, receiver, field string) bool {
	for _, file := range pkg.files {
		for _, item := range file.tree.Decls {
			fn, ok := item.(*ast.FuncDecl)
			if !ok || receiverType(fn) != receiver || receiverName(fn) == nil || fn.Body == nil {
				continue
			}
			id := fn.Recv.List[0].Names[0]
			used := map[*ast.Ident]bool{}
			stable := true
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if !stable {
					return false
				}
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if sameID211(n.X, id) {
						used[n.X.(*ast.Ident)] = true
					}
				case *ast.Ident:
					if sameID211(n, id) && !used[n] {
						stable = false
					}
				case *ast.AssignStmt:
					for _, target := range n.Lhs {
						stable = stable && !delegatedReceiverField(target, id, field)
					}
				case *ast.UnaryExpr:
					stable = n.Op != token.AND || !delegatedReceiverField(n.X, id, field)
				case *ast.IncDecStmt:
					stable = !delegatedReceiverField(n.X, id, field)
				}
				return stable
			})
			if !stable {
				return false
			}
		}
	}
	return true
}

func delegatedOrganizationCheck(pkg packageSyntax, handler selectedLocalFunc, policy, contextField, orgField string) (ast.Expr, *Evidence, []ast.Stmt) {
	body := handler.decl.Body.List
	if len(body) < 3 || receiverName(handler.decl) == nil {
		return nil, nil, nil
	}
	config, fields := delegatedAssignedCall(body[0], 2)
	if config == nil || len(config.Args) != 0 || delegatedPairRejection(body[1], fields[1]) == nil {
		return nil, nil, nil
	}
	orgGuard, ok := body[2].(*ast.IfStmt)
	if !ok {
		return nil, nil, nil
	}
	call, errIDs := delegatedAssignedCall(orgGuard.Init, 1)
	if call == nil || len(call.Args) != 1 || delegatedPairRejection(orgGuard, errIDs[0]) == nil {
		return nil, nil, nil
	}
	role, ok := call.Args[0].(*ast.SelectorExpr)
	if !ok || !sameID211(role.X, fields[0]) {
		return nil, nil, nil
	}
	owner := ruleFunction{handler.file, handler.decl}
	guard, found := owner.p.guardDefinition(owner.fn, call.Fun)
	if !found || guard.fn.Name.Name != policy || receiverType(guard.fn) != receiverType(handler.decl) ||
		localNamedFunction(pkg, policy, receiverType(handler.decl)).decl != guard.fn ||
		guard.fn.Body == nil || len(guard.fn.Body.List) != 2 || receiverName(guard.fn) == nil || !delegatedErrorResult(guard.fn) ||
		len(guard.fn.Type.Params.List) != 1 || len(guard.fn.Type.Params.List[0].Names) != 1 {
		return nil, nil, nil
	}
	check, ok := guard.fn.Body.List[0].(*ast.IfStmt)
	done, success := guard.fn.Body.List[1].(*ast.ReturnStmt)
	if !ok || check.Init != nil || check.Else != nil || len(check.Body.List) != 1 ||
		!success || len(done.Results) != 1 || !nilLiteral(done.Results[0]) {
		return nil, nil, nil
	}
	comparison, ok := check.Cond.(*ast.BinaryExpr)
	denied, returned := check.Body.List[0].(*ast.ReturnStmt)
	if !ok || comparison.Op != token.NEQ || !returned || len(denied.Results) != 1 ||
		!delegatedNonNilError(pkg, guard.p, denied.Results[0], nil, 0) {
		return nil, nil, nil
	}
	receiver := guard.fn.Recv.List[0].Names[0]
	parameter := guard.fn.Type.Params.List[0].Names[0]
	org := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == orgField && directDelegatedContext(sel.X, receiver, contextField)
	}
	if !(org(comparison.X) && sameID211(comparison.Y, parameter) || org(comparison.Y) && sameID211(comparison.X, parameter)) {
		return nil, nil, nil
	}
	evidence := detectionEvidence(guard.p, check)
	return role, &evidence, body[3:]
}

func delegatedPairRejection(stmt ast.Stmt, errID *ast.Ident) *ast.IfStmt {
	guard := delegatedReject(stmt, errID)
	if guard == nil || len(guard.Body.List) != 1 {
		return nil
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !nilLiteral(ret.Results[0]) || !sameID211(ret.Results[1], errID) {
		return nil
	}
	return guard
}

func bindDelegatedWrite(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, handler selectedLocalFunc,
	contextField string, statements []ast.Stmt, row *SecurityPath) {
	owner := ruleFunction{handler.file, handler.decl}
	receiver := owner.fn.Recv.List[0].Names[0]
	for _, stmt := range statements {
		if delegatedMethodModified(stmt, receiver) {
			return
		}
		if _, stop := stmt.(*ast.ReturnStmt); stop {
			return
		}
		branch, eligible := stmt.(*ast.IfStmt)
		if !eligible {
			continue
		}
		call, ids := delegatedAssignedCall(branch.Init, 1)
		if call == nil || delegatedPairRejection(branch, ids[0]) == nil {
			continue
		}
		helper, found := owner.p.guardDefinition(owner.fn, call.Fun)
		if !found || receiverName(helper.fn) == nil || helper.fn.Body == nil {
			continue
		}
		interfaceCall, member := delegatedStoreWrite(pkg, helper, contextField)
		if interfaceCall == nil {
			continue
		}
		method, effect := delegatedConcreteWrite(pkg, ref, identity, member, interfaceCall.Fun.(*ast.SelectorExpr).Sel.Name)
		if effect == nil {
			continue
		}
		row.Route = append(row.Route, detectionEvidence(owner.p, call), detectionEvidence(helper.p, interfaceCall))
		row.Effects = append(row.Effects, detectionEvidence(method.file, effect))
		return
	}
}

func delegatedStoreWrite(pkg packageSyntax, helper ruleFunction, context string) (*ast.CallExpr, string) {
	if len(helper.fn.Body.List) != 4 || helper.fn.Type.Params.NumFields() != 2 {
		return nil, ""
	}
	ss := helper.fn.Body.List
	marshal, keys := delegatedAssignedCall(ss[0], 2)
	if marshal == nil || helper.p.symbol(marshal.Fun) != "encoding/json.Marshal" || len(marshal.Args) != 1 {
		return nil, ""
	}
	check := delegatedReject(ss[1], keys[1])
	if check == nil || !delegatedWriteError(pkg, helper.p, check, keys[1]) {
		return nil, ""
	}
	ifWrite, ok := ss[2].(*ast.IfStmt)
	if !ok {
		return nil, ""
	}
	put, vars := delegatedAssignedCall(ifWrite.Init, 1)
	if put == nil || len(put.Args) != 2 || !sameID211(put.Args[1], keys[0]) ||
		delegatedReject(ifWrite, vars[0]) == nil || !delegatedWriteError(pkg, helper.p, ifWrite, vars[0]) {
		return nil, ""
	}
	method, ok := put.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, ""
	}
	store, ok := method.X.(*ast.SelectorExpr)
	if !ok || !directDelegatedContext(store.X, helper.fn.Recv.List[0].Names[0], context) {
		return nil, ""
	}
	done, ok := ss[3].(*ast.ReturnStmt)
	if !ok || len(done.Results) != 1 || !nilLiteral(done.Results[0]) {
		return nil, ""
	}
	return put, store.Sel.Name
}

func delegatedWriteError(pkg packageSyntax, p parsed, guard *ast.IfStmt, id *ast.Ident) bool {
	if len(guard.Body.List) != 1 {
		return false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 1 && delegatedNonNilError(pkg, p, ret.Results[0], id, 0)
}

func delegatedConcreteWrite(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, store, name string) (selectedLocalFunc, *ast.CallExpr) {
	method, call := delegatedSDKAdapterCall(pkg, ref, identity, store, name)
	if call == nil || !detectionWrite(sdkCallName(call, method.file.imports)) {
		return selectedLocalFunc{}, nil
	}
	return method, call
}

func delegatedSDKAdapterCall(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, store, name string) (selectedLocalFunc, *ast.CallExpr) {
	field := structField(pkg, identity.name, store).decl
	if field == nil {
		return selectedLocalFunc{}, nil
	}
	ifaceName, ok := field.Type.(*ast.Ident)
	if !ok {
		return selectedLocalFunc{}, nil
	}
	_, ifaceDecl := localNamedType(pkg, ifaceName.Name)
	if ifaceDecl == nil {
		return selectedLocalFunc{}, nil
	}
	iface, ok := ifaceDecl.Type.(*ast.InterfaceType)
	if !ok {
		return selectedLocalFunc{}, nil
	}
	for _, element := range identity.literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := pair.Key.(*ast.Ident)
		concrete, literal := pair.Value.(*ast.CompositeLit)
		if !ok || key.Name != store || !literal || len(concrete.Elts) != 0 {
			continue
		}
		typ, ok := concrete.Type.(*ast.Ident)
		if !ok {
			continue
		}
		method := concreteAdapterMethods(iface, pkg, pkg, typ.Name)[name].impl
		if method.decl == nil {
			return selectedLocalFunc{}, nil
		}
		call := singleReturnCall(method.decl)
		if call != nil {
			api := sdkCallName(call, method.file.imports)
			if ref.Methods[api] != "" {
				return method, call
			}
		}
	}
	return selectedLocalFunc{}, nil
}
