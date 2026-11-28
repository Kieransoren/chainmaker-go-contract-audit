package audit

import (
	"go/ast"
	"go/token"
)

const delegatedOrganizationGuard = "SDK_TRANSACTION_SENDER_ORGANIZATION_CHECKED_GUARD"
const delegatedOrganizationSDKSum = "h1:ur3M6DAWtS5FchnKFuh9ThxFnHUlM98mnct32Zq+bDU="

type delegatedOrganization struct {
	identity    Evidence
	initializer Evidence
	name        string
	orgField    string
	literal     *ast.CompositeLit
}

func bindDelegatedOrganization(source Snapshot, files []parsed, ref SDKReference, entry delegatedCase, policy, ruleset string, row *SecurityPath) {
	if len(entry.forwards) != 2 || ref.Status != "DECLARED_VERSION_MATCH" || ref.DeclaredVersion != "v2.3.4" ||
		ref.Methods["GetSenderOrgId"] != "GetSenderOrgId() (string, error)" ||
		!storeRolePinnedModule(source, storeRoleSDK, ref.DeclaredVersion, delegatedOrganizationSDKSum) {
		return
	}
	pkg := packageSyntax{files: files, valid: true}
	if !stableCallPackage(pkg) || !stableDelegatedSDKInstance(pkg) {
		return
	}
	for _, file := range files {
		if file.tree.Scope.Lookup("error") != nil {
			return
		}
	}
	identity, param := delegatedCheckedContext(pkg, entry)
	if param == nil {
		return
	}
	service, contextField, call := delegatedHandler(pkg, entry, identity.name, param)
	if service.decl == nil || !stableDelegatedReceiver(pkg, receiverType(service.decl), contextField) {
		return
	}
	argument, decision, after := delegatedOrganizationCheck(pkg, service, policy, contextField, identity.orgField)
	if decision == nil {
		return
	}
	row.SDKVersion, row.SDKInterfaceSHA = ref.DeclaredVersion, ref.InterfaceSHA
	row.Route = append([]Evidence{row.Route[0], identity.initializer}, row.Route[1:]...)
	row.Route = append(row.Route, detectionEvidence(entry.owner.p, call), detectionEvidence(service.file, service.decl.Body.List[2]))
	row.Authorities = []AuthorityBinding{{Kind: delegatedOrganizationGuard, IdentityMethod: "GetSenderOrgId",
		IdentityScope: senderAttributeScope("GetSenderOrgId"), Identity: identity.identity,
		Authority: detectionEvidence(service.file, argument), Decision: *decision}}
	if ruleset != legacyDetectionRulesR23 {
		read := delegatedRoleRead(pkg, ref, identity, service, contextField, argument)
		if read != nil && (usesRulesR26(ruleset) || ruleset == legacyDetectionRulesR25) {
			role := argument.(*ast.SelectorExpr).Sel.Name
			read.Initializers = delegatedRoleInitializers(pkg, ref, identity, entry, param, contextField, role, *read)
		}
		row.Authorities[0].RoleRead = read
	}
	bindDelegatedWrite(pkg, ref, identity, service, contextField, after, row)
}

func delegatedAssignedCall(stmt ast.Stmt, size int) (*ast.CallExpr, []*ast.Ident) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Rhs) != 1 || len(assign.Lhs) != size {
		return nil, nil
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return nil, nil
	}
	ids := make([]*ast.Ident, size)
	for i, target := range assign.Lhs {
		id, ok := target.(*ast.Ident)
		if !ok || id.Obj == nil || id.Name == "_" {
			return nil, nil
		}
		ids[i] = id
	}
	return call, ids
}

func delegatedFreeFunction(pkg packageSyntax, p parsed, call *ast.CallExpr) selectedLocalFunc {
	id, ok := call.Fun.(*ast.Ident)
	if !ok || (id.Obj != nil && id.Obj.Kind != ast.Fun) || p.imports[id.Name] != "" || call.Ellipsis.IsValid() {
		return selectedLocalFunc{}
	}
	f := localNamedFunction(pkg, id.Name, "")
	if f.decl == nil || f.decl.Type.Params.NumFields() != len(call.Args) {
		return selectedLocalFunc{}
	}
	return f
}

func delegatedReject(stmt ast.Stmt, errID *ast.Ident) *ast.IfStmt {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Else != nil || len(guard.Body.List) == 0 || !guardComparison(guard.Cond, errID, nilLiteral) {
		return nil
	}
	return guard
}

func delegatedCheckedContext(pkg packageSyntax, entry delegatedCase) (delegatedOrganization, *ast.Ident) {
	var identity delegatedOrganization
	hop := entry.forwards[1]
	body := hop.owner.fn.Body.List
	if len(body) < 3 {
		return identity, nil
	}
	ctxCall, vars := delegatedAssignedCall(body[0], 2)
	routeCall, _ := delegatedAssignedCall(body[2], 2)
	if ctxCall == nil || routeCall != hop.call || len(ctxCall.Args) != 0 || delegatedMethodModified(body[2], vars[0]) {
		return identity, nil
	}
	guard := delegatedReject(body[1], vars[1])
	if guard == nil || guard.Init != nil {
		return identity, nil
	}
	items := guard.Body.List
	for _, stmt := range items[:len(items)-1] {
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			return identity, nil
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok || sdkCallName(call, hop.owner.p.imports) != "Errorf" {
			return identity, nil
		}
	}
	ret, ok := items[len(items)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return identity, nil
	}
	reject, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !isSDKSelector(hop.owner.p, reject.Fun, "Error") {
		return identity, nil
	}
	ctor := delegatedFreeFunction(pkg, hop.owner.p, ctxCall)
	identity = delegatedOrganizationContext(pkg, ctor)
	if identity.name == "" {
		return identity, nil
	}
	i := 0
	var target *ast.Ident
	for _, parameter := range entry.owner.fn.Type.Params.List {
		for _, name := range parameter.Names {
			if sameID211(hop.call.Args[i], vars[0]) {
				typ, ok := parameter.Type.(*ast.Ident)
				if target != nil || !ok || typ.Name != identity.name {
					return identity, nil
				}
				target = name
			}
			i++
		}
	}
	return identity, target
}

func delegatedOrganizationContext(pkg packageSyntax, ctor selectedLocalFunc) delegatedOrganization {
	var out delegatedOrganization
	if ctor.decl == nil || len(ctor.decl.Body.List) < 3 || len(ctor.decl.Body.List) > 32 {
		return out
	}
	body := ctor.decl.Body.List
	get, ids := delegatedAssignedCall(body[0], 2)
	if get == nil || len(get.Args) != 0 || sdkCallName(get, ctor.file.imports) != "GetSenderOrgId" {
		return out
	}
	guard := delegatedReject(body[1], ids[1])
	if guard == nil || guard.Init != nil || len(guard.Body.List) != 1 {
		return out
	}
	failure, failed := guard.Body.List[0].(*ast.ReturnStmt)
	success, returned := body[len(body)-1].(*ast.ReturnStmt)
	if !failed || !returned || len(failure.Results) != 2 || len(success.Results) != 2 || !nilLiteral(success.Results[1]) ||
		!delegatedNonNilError(pkg, ctor.file, failure.Results[1], ids[1], 0) {
		return out
	}
	if !delegatedContextContinuation(pkg, ctor.file, body[2:len(body)-1], ids[0]) || delegatedMethodModified(success, ids[0]) {
		return out
	}
	literal, ok := success.Results[0].(*ast.CompositeLit)
	if !ok {
		return out
	}
	typ, ok := literal.Type.(*ast.Ident)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	for _, expr := range literal.Elts {
		pair, ok := expr.(*ast.KeyValueExpr)
		if !ok {
			return delegatedOrganization{}
		}
		key, ok := pair.Key.(*ast.Ident)
		if !ok || seen[key.Name] {
			return delegatedOrganization{}
		}
		seen[key.Name] = true
		if !sameID211(pair.Value, ids[0]) {
			continue
		}
		if out.orgField != "" {
			return delegatedOrganization{}
		}
		field := structField(pkg, typ.Name, key.Name)
		if field.decl == nil {
			return delegatedOrganization{}
		}
		base, ok := field.decl.Type.(*ast.Ident)
		if !ok || base.Name != "string" || base.Obj != nil {
			return delegatedOrganization{}
		}
		out = delegatedOrganization{detectionEvidence(ctor.file, get), detectionEvidence(ctor.file, pair), typ.Name, key.Name, literal}
	}
	return out
}

func delegatedContextContinuation(pkg packageSyntax, p parsed, body []ast.Stmt, selector *ast.Ident) bool {
	if len(body)%2 != 0 {
		return false
	}
	for i := 0; i < len(body); i += 2 {
		call, ids := delegatedAssignedCall(body[i], 2)
		if call == nil || delegatedMethodModified(body[i], selector) || delegatedMethodModified(body[i+1], selector) {
			return false
		}
		reject := delegatedReject(body[i+1], ids[1])
		if reject == nil || reject.Init != nil || len(reject.Body.List) != 1 {
			return false
		}
		ret, ok := reject.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 2 || !delegatedNonNilError(pkg, p, ret.Results[1], ids[1], 0) {
			return false
		}
	}
	return true
}

func stableDelegatedSDKInstance(pkg packageSyntax) bool {
	for _, file := range pkg.files {
		refs, receiver := map[*ast.SelectorExpr]bool{}, map[*ast.SelectorExpr]bool{}
		ast.Inspect(file.tree, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && isSDKSelector(file, sel, "Instance") {
				refs[sel] = true
			}
			if call, ok := n.(*ast.CallExpr); ok && sdkCallName(call, file.imports) != "" {
				receiver[call.Fun.(*ast.SelectorExpr).X.(*ast.SelectorExpr)] = true
			}
			return true
		})
		for ref := range refs {
			if !receiver[ref] {
				return false
			}
		}
	}
	return true
}

// A concrete error constructor cannot convert the failure branch to success.
func delegatedNonNilError(pkg packageSyntax, p parsed, expression ast.Expr, checked *ast.Ident, depth int) bool {
	if checked != nil && sameID211(expression, checked) {
		return true
	}
	call, ok := expression.(*ast.CallExpr)
	if !ok || depth >= 3 {
		return false
	}
	if p.symbol(call.Fun) == "errors.New" || p.symbol(call.Fun) == "fmt.Errorf" {
		return true
	}
	fn := delegatedFreeFunction(pkg, p, call)
	if fn.decl == nil || len(fn.decl.Body.List) != 1 || !delegatedErrorResult(fn.decl) {
		return false
	}
	ret, ok := fn.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	if address, ok := ret.Results[0].(*ast.UnaryExpr); ok && address.Op == token.AND {
		_, fresh := address.X.(*ast.CompositeLit)
		return fresh
	}
	return delegatedNonNilError(pkg, fn.file, ret.Results[0], nil, depth+1)
}

func delegatedErrorResult(fn *ast.FuncDecl) bool {
	results := fn.Type.Results
	if results == nil || results.NumFields() != 1 {
		return false
	}
	name, ok := results.List[0].Type.(*ast.Ident)
	return ok && name.Name == "error" && name.Obj == nil
}
