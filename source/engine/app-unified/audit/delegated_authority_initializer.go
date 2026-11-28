package audit

import (
	"go/ast"
	"go/token"
)

// RoleStateInitializer is a source path to the supplied configuration value.
// It establishes neither that a transaction ran nor that every writer is known.
type RoleStateInitializer struct {
	Entry          string     `json:"entry"`
	Dispatch       Evidence   `json:"dispatch_selector"`
	LifecycleCalls []Evidence `json:"lifecycle_calls,omitempty"`
	RoleValue      Evidence   `json:"role_value"`
	ExistingRead   Evidence   `json:"existing_read"`
	SDKWrite       Evidence   `json:"sdk_write"`
	CheckedGuards  []Evidence `json:"checked_guards"`
}

func (row RoleStateInitializer) evidence() []Evidence {
	evidence := []Evidence{row.Dispatch, row.RoleValue, row.ExistingRead, row.SDKWrite}
	return append(append(evidence, row.LifecycleCalls...), row.CheckedGuards...)
}

func delegatedRoleInitializers(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, entry delegatedCase,
	param *ast.Ident, context, role string, state RoleStateRead) []RoleStateInitializer {
	var proven []RoleStateInitializer
	for _, raw := range entry.dispatch.Body.List {
		clause := raw.(*ast.CaseClause)
		if len(clause.List) != 1 {
			continue
		}
		name, ok := literalString(clause.List[0])
		if !ok {
			continue
		}
		route := delegatedCase{owner: entry.owner, dispatch: entry.dispatch, clause: clause, forwards: entry.forwards,
			selector: detectionEvidence(entry.owner.p, clause.List[0])}
		handler, field, call := delegatedHandler(pkg, route, identity.name, param)
		if handler.decl == nil || field != context || len(call.Args) != 1 {
			continue
		}
		value, config := initializerRoleField(pkg, handler.decl, call.Args[0], role, state)
		if value == nil {
			continue
		}
		owner := ruleFunction{handler.file, handler.decl}
		checked := initializerRoleWrite(pkg, ref, identity, owner, config, context, role, state)
		if checked == nil {
			continue
		}
		checked.Entry, checked.Dispatch = name, route.selector
		checked.RoleValue = detectionEvidence(route.owner.p, value)
		checked.LifecycleCalls = initializerLifecycleCalls(pkg, route, name)
		proven = append(proven, *checked)
	}
	return proven
}

func initializerRoleField(pkg packageSyntax, fn *ast.FuncDecl, expression ast.Expr, role string, read RoleStateRead) (*ast.KeyValueExpr, *ast.Ident) {
	parameters := fn.Type.Params.List
	if len(parameters) != 1 || len(parameters[0].Names) != 1 || receiverName(fn) == nil {
		return nil, nil
	}
	typ, ok := parameters[0].Type.(*ast.Ident)
	literal, constructor := expression.(*ast.CompositeLit)
	if !ok || !constructor {
		return nil, nil
	}
	goType, named := literal.Type.(*ast.Ident)
	if !named || goType.Name != typ.Name {
		return nil, nil
	}
	jsonField, declaration, plain := delegatedRoleJSONField(pkg, typ.Name, role)
	if !plain || jsonField != read.JSONField || declaration != read.RoleField {
		return nil, nil
	}
	for _, file := range pkg.files {
		for _, decl := range file.tree.Decls {
			method, ok := decl.(*ast.FuncDecl)
			if ok && receiverType(method) == typ.Name && (method.Name.Name == "MarshalJSON" || method.Name.Name == "MarshalText") {
				return nil, nil
			}
		}
	}
	var result *ast.KeyValueExpr
	seen := map[string]bool{}
	for _, element := range literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			return nil, nil
		}
		key, ok := pair.Key.(*ast.Ident)
		if !ok || seen[key.Name] {
			return nil, nil
		}
		seen[key.Name] = true
		if key.Name == role {
			result = pair
		}
	}
	return result, parameters[0].Names[0]
}

func initializerLifecycleCalls(pkg packageSyntax, route delegatedCase, selector string) []Evidence {
	var points []Evidence
	contract := receiverType(route.forwards[0].owner.fn)
	for _, name := range []string{"InitContract", "UpgradeContract"} {
		fn := localNamedFunction(pkg, name, contract)
		if fn.decl == nil || fn.decl.Type.Params.NumFields() != 0 {
			continue
		}
		unit := factUnit{fn.file.f, fn.file.tree, fn.file.set, fn.file.imports}
		call := singleReturnCall(fn.decl)
		if call == nil || len(call.Args) != 1 || !responseType222(factFunction{&unit, fn.decl}) {
			continue
		}
		target := delegatedFreeFunction(pkg, fn.file, call)
		value, ok := literalString(call.Args[0])
		if ok && value == selector && target.decl == route.forwards[1].owner.fn {
			points = append(points, detectionEvidence(fn.file, fn.decl))
		}
	}
	return points
}

func initializerRoleWrite(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, owner ruleFunction,
	config *ast.Ident, context, role string, state RoleStateRead) *RoleStateInitializer {
	steps := owner.fn.Body.List
	if len(steps) > 60 {
		return nil
	}
	for i, stmt := range steps {
		if i+4 >= len(steps) || !initializerRoleStable(stmt, config, role) {
			return nil
		}
		if _, stop := stmt.(*ast.ReturnStmt); stop {
			return nil
		}
		matcher, ok := stmt.(*ast.IfStmt)
		if !ok || !initializerOrgStop(pkg, owner, matcher, config, context, role, identity.orgField) {
			continue
		}
		read, ids := delegatedAssignedCall(steps[i+1], 2)
		if read == nil || len(read.Args) != 1 || !sameStateKey(pkg, owner.p, read.Args[0], state.StateKey) {
			return nil
		}
		sdkRead := initializerAdapterRead(pkg, ref, identity, owner, read, context, state.StateField)
		onReadError := delegatedReject(steps[i+2], ids[1])
		existing, ok := steps[i+3].(*ast.IfStmt)
		if sdkRead == nil || onReadError == nil || !initializerPairStop(pkg, owner.p, onReadError, ids[1]) ||
			!ok || !initializerExisting(existing.Cond, ids[0]) || !initializerPairStop(pkg, owner.p, existing, nil) {
			return nil
		}
		for _, candidate := range steps[i+4:] {
			branch, ok := candidate.(*ast.IfStmt)
			if ok {
				if write := initializerAdapterWrite(pkg, ref, identity, owner, branch, config, context, state); write != nil {
					return &RoleStateInitializer{ExistingRead: *sdkRead, SDKWrite: *write,
						CheckedGuards: []Evidence{detectionEvidence(owner.p, matcher), detectionEvidence(owner.p, onReadError),
							detectionEvidence(owner.p, existing), detectionEvidence(owner.p, branch)}}
				}
			}
			if _, stop := candidate.(*ast.ReturnStmt); stop || !initializerRoleStable(candidate, config, role) {
				return nil
			}
		}
		return nil
	}
	return nil
}

func initializerOrgStop(pkg packageSyntax, owner ruleFunction, branch *ast.IfStmt, config *ast.Ident, context, role, org string) bool {
	if !initializerPairStop(pkg, owner.p, branch, nil) {
		return false
	}
	compare, ok := branch.Cond.(*ast.BinaryExpr)
	if !ok || compare.Op != token.NEQ {
		return false
	}
	roleValue := func(expr ast.Expr) bool {
		field, ok := expr.(*ast.SelectorExpr)
		return ok && field.Sel.Name == role && sameID211(field.X, config)
	}
	sender := func(expr ast.Expr) bool {
		field, ok := expr.(*ast.SelectorExpr)
		return ok && field.Sel.Name == org && directDelegatedContext(field.X, owner.fn.Recv.List[0].Names[0], context)
	}
	return roleValue(compare.X) && sender(compare.Y) || roleValue(compare.Y) && sender(compare.X)
}

func initializerPairStop(pkg packageSyntax, p parsed, branch *ast.IfStmt, checked *ast.Ident) bool {
	if branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 2 && nilLiteral(ret.Results[0]) && delegatedNonNilError(pkg, p, ret.Results[1], checked, 0)
}

func initializerExisting(expr ast.Expr, old *ast.Ident) bool {
	compare, ok := expr.(*ast.BinaryExpr)
	if !ok || compare.Op != token.GTR {
		return false
	}
	length, ok := compare.X.(*ast.CallExpr)
	if !ok || length.Ellipsis.IsValid() || len(length.Args) != 1 || !sameID211(length.Args[0], old) {
		return false
	}
	name, builtin := length.Fun.(*ast.Ident)
	zero, number := numericLiteral(compare.Y)
	return builtin && name.Name == "len" && name.Obj == nil && number && zero == 0
}

func initializerRoleStable(stmt ast.Stmt, config *ast.Ident, role string) bool {
	if delegatedMethodModified(stmt, config) {
		return false
	}
	stable := true
	ast.Inspect(stmt, func(n ast.Node) bool {
		if !stable {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, expr := range node.Lhs {
				stable = stable && !delegatedReceiverField(expr, config, role)
			}
		case *ast.UnaryExpr:
			stable = node.Op != token.AND || !(sameID211(node.X, config) || delegatedReceiverField(node.X, config, role))
		case *ast.IncDecStmt:
			stable = !delegatedReceiverField(node.X, config, role)
		}
		return stable
	})
	return stable
}

func sameStateKey(pkg packageSyntax, p parsed, expression ast.Expr, expected string) bool {
	value, _, ok := delegatedFixedString(pkg, p, expression)
	return ok && value == expected
}

func initializerAdapterRead(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, owner ruleFunction,
	read *ast.CallExpr, context, field string) *Evidence {
	method, ok := read.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	store, ok := method.X.(*ast.SelectorExpr)
	if !ok || !directDelegatedContext(store.X, owner.fn.Recv.List[0].Names[0], context) {
		return nil
	}
	bound, sdk := delegatedSDKAdapterCall(pkg, ref, identity, store.Sel.Name, method.Sel.Name)
	return initializerStateForward(pkg, bound, sdk, "GetStateByte", field, 1)
}

func initializerAdapterWrite(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, owner ruleFunction, branch *ast.IfStmt,
	config *ast.Ident, context string, state RoleStateRead) *Evidence {
	call, ids := delegatedAssignedCall(branch.Init, 1)
	if call == nil || len(call.Args) != 2 || delegatedPairRejection(branch, ids[0]) == nil ||
		!sameStateKey(pkg, owner.p, call.Args[0], state.StateKey) || !delegatedAddressOf(call.Args[1], config) {
		return nil
	}
	helper := delegatedSameReceiver(pkg, owner, call)
	if helper.fn == nil {
		return nil
	}
	write, store := delegatedStoreWrite(pkg, helper, context)
	if write == nil || len(helper.fn.Type.Params.List) != 2 {
		return nil
	}
	parameters := helper.fn.Type.Params.List
	encode, _ := delegatedAssignedCall(helper.fn.Body.List[0], 2)
	if len(parameters[0].Names) != 1 || len(parameters[1].Names) != 1 ||
		!sameID211(write.Args[0], parameters[0].Names[0]) || !sameID211(encode.Args[0], parameters[1].Names[0]) {
		return nil
	}
	bound, sdk := delegatedSDKAdapterCall(pkg, ref, identity, store, write.Fun.(*ast.SelectorExpr).Sel.Name)
	return initializerStateForward(pkg, bound, sdk, "PutStateByte", state.StateField, 2)
}

func initializerStateForward(pkg packageSyntax, method selectedLocalFunc, call *ast.CallExpr, api, field string, arity int) *Evidence {
	if call == nil || len(call.Args) != arity+1 || sdkCallName(call, method.file.imports) != api ||
		!sameStateKey(pkg, method.file, call.Args[1], field) {
		return nil
	}
	parameters := method.decl.Type.Params.List
	if len(parameters) != arity || len(parameters[0].Names) != 1 || !sameID211(call.Args[0], parameters[0].Names[0]) {
		return nil
	}
	if arity == 2 && (len(parameters[1].Names) != 1 || !sameID211(call.Args[2], parameters[1].Names[0])) {
		return nil
	}
	evidence := detectionEvidence(method.file, call)
	return &evidence
}
