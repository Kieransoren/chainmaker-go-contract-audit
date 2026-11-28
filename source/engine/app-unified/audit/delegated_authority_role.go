package audit

import (
	"go/ast"
	"go/token"
	"reflect"
	"strconv"
	"strings"
)

// RoleStateRead binds the exact role argument to a checked SDK state read and
// JSON field. It does not attest to the deployment or to state initialization.
type RoleStateRead struct {
	StateKey      string                 `json:"state_key"`
	StateField    string                 `json:"state_field"`
	JSONField     string                 `json:"json_field"`
	KeyValue      Evidence               `json:"key_value"`
	FieldValue    Evidence               `json:"field_value"`
	RoleField     Evidence               `json:"role_field"`
	SDKRead       Evidence               `json:"sdk_read"`
	Decode        Evidence               `json:"decode"`
	CheckedGuards []Evidence             `json:"checked_guards"`
	Initializers  []RoleStateInitializer `json:"initializers,omitempty"`
}

func (read RoleStateRead) evidence() []Evidence {
	refs := append([]Evidence{read.KeyValue, read.FieldValue, read.RoleField, read.SDKRead, read.Decode}, read.CheckedGuards...)
	for _, row := range read.Initializers {
		refs = append(refs, row.evidence()...)
	}
	return refs
}

type roleRecordAccess struct {
	key, jsonField string
	keyValue, role Evidence
	loader         ruleFunction
	guards         []Evidence
}

func delegatedRoleRead(pkg packageSyntax, ref SDKReference, identity delegatedOrganization, handler selectedLocalFunc,
	context string, argument ast.Expr) *RoleStateRead {
	role, ok := argument.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	for _, file := range pkg.files {
		if file.tree.Scope.Lookup("true") != nil || file.tree.Scope.Lookup("false") != nil {
			return nil
		}
	}
	load, ids := delegatedAssignedCall(handler.decl.Body.List[0], 2)
	if load == nil || !sameID211(role.X, ids[0]) {
		return nil
	}
	checked := delegatedPairRejection(handler.decl.Body.List[1], ids[1])
	if checked == nil || checked.Init != nil {
		return nil
	}
	owner := ruleFunction{handler.file, handler.decl}
	query := delegatedSameReceiver(pkg, owner, load)
	for depth := 0; depth < 3 && query.fn != nil; depth++ {
		call := singleReturnCall(query.fn)
		if call == nil || len(call.Args) != 0 {
			break
		}
		query = delegatedSameReceiver(pkg, query, call)
	}
	config, ok := delegatedRoleRecord(pkg, query, role.Sel.Name)
	if !ok {
		return nil
	}
	read, member, decode, checks := delegatedJSONRead(pkg, config.loader, context)
	if read == nil {
		return nil
	}
	selector := read.Fun.(*ast.SelectorExpr)
	method, sdk := delegatedSDKAdapterCall(pkg, ref, identity, member, selector.Sel.Name)
	if sdk == nil || sdkCallName(sdk, method.file.imports) != "GetStateByte" || len(sdk.Args) != 2 ||
		method.decl.Type.Params.NumFields() != 1 || len(method.decl.Type.Params.List[0].Names) != 1 ||
		!sameID211(sdk.Args[0], method.decl.Type.Params.List[0].Names[0]) {
		return nil
	}
	field, fieldSource, ok := delegatedFixedString(pkg, method.file, sdk.Args[1])
	if !ok {
		return nil
	}
	checks = append(checks, config.guards...)
	checks = append(checks, detectionEvidence(handler.file, checked))
	return &RoleStateRead{StateKey: config.key, StateField: field, JSONField: config.jsonField, KeyValue: config.keyValue,
		FieldValue: fieldSource, RoleField: config.role, SDKRead: detectionEvidence(method.file, sdk),
		Decode: detectionEvidence(config.loader.p, decode), CheckedGuards: checks}
}

func delegatedSameReceiver(pkg packageSyntax, owner ruleFunction, call *ast.CallExpr) ruleFunction {
	next, ok := owner.p.guardDefinition(owner.fn, call.Fun)
	if !ok || receiverName(next.fn) == nil || next.fn.Body == nil || call.Ellipsis.IsValid() ||
		next.fn.Type.Params.NumFields() != len(call.Args) || localNamedFunction(pkg, next.fn.Name.Name, receiverType(owner.fn)).decl != next.fn {
		return ruleFunction{}
	}
	return next
}

func delegatedRoleRecord(pkg packageSyntax, query ruleFunction, role string) (roleRecordAccess, bool) {
	var out roleRecordAccess
	if query.fn == nil || len(query.fn.Body.List) != 5 {
		return out, false
	}
	steps := query.fn.Body.List
	decl, ok := steps[0].(*ast.DeclStmt)
	if !ok {
		return out, false
	}
	vars, ok := decl.Decl.(*ast.GenDecl)
	if !ok || vars.Tok != token.VAR || len(vars.Specs) != 1 {
		return out, false
	}
	spec := vars.Specs[0].(*ast.ValueSpec)
	typ, ok := spec.Type.(*ast.Ident)
	if !ok || len(spec.Names) != 1 || len(spec.Values) != 0 {
		return out, false
	}
	field, roleSource, ok := delegatedRoleJSONField(pkg, typ.Name, role)
	if !ok {
		return out, false
	}
	load, ids := delegatedAssignedCall(steps[1], 2)
	if load == nil || len(load.Args) != 2 || !delegatedAddressOf(load.Args[1], spec.Names[0]) {
		return out, false
	}
	err := delegatedPairRejection(steps[2], ids[1])
	if err == nil || err.Init != nil || !delegatedMissingRecord(pkg, query.p, steps[3], ids[0]) {
		return out, false
	}
	ret, ok := steps[4].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !delegatedAddressOf(ret.Results[0], spec.Names[0]) || !nilLiteral(ret.Results[1]) {
		return out, false
	}
	key, keySource, ok := delegatedFixedString(pkg, query.p, load.Args[0])
	if !ok {
		return out, false
	}
	loader := delegatedSameReceiver(pkg, query, load)
	return roleRecordAccess{key: key, jsonField: field, keyValue: keySource, role: roleSource, loader: loader,
		guards: []Evidence{detectionEvidence(query.p, err), detectionEvidence(query.p, steps[3])}}, loader.fn != nil
}

func delegatedAddressOf(expr ast.Expr, id *ast.Ident) bool {
	address, ok := expr.(*ast.UnaryExpr)
	return ok && address.Op == token.AND && sameID211(address.X, id)
}

func delegatedMissingRecord(pkg packageSyntax, p parsed, stmt ast.Stmt, found *ast.Ident) bool {
	branch, ok := stmt.(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	cond, ok := branch.Cond.(*ast.UnaryExpr)
	ret, returned := branch.Body.List[0].(*ast.ReturnStmt)
	return ok && cond.Op == token.NOT && sameID211(cond.X, found) && returned && len(ret.Results) == 2 &&
		nilLiteral(ret.Results[0]) && delegatedNonNilError(pkg, p, ret.Results[1], nil, 0)
}

func delegatedRoleJSONField(pkg packageSyntax, name, role string) (string, Evidence, bool) {
	p, entry := localNamedType(pkg, name)
	if entry == nil {
		return "", Evidence{}, false
	}
	structure, ok := entry.Type.(*ast.StructType)
	if !ok || len(structure.Fields.List) > 32 {
		return "", Evidence{}, false
	}
	for _, f := range pkg.files {
		for _, declaration := range f.tree.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if ok && receiverType(fn) == name && (fn.Name.Name == "UnmarshalJSON" || fn.Name.Name == "UnmarshalText") {
				return "", Evidence{}, false
			}
		}
	}
	var jsonField string
	var evidence Evidence
	seen := map[string]bool{}
	for _, field := range structure.Fields.List {
		typ, ok := field.Type.(*ast.Ident)
		if !ok || typ.Name != "string" || typ.Obj != nil || len(field.Names) != 1 || !field.Names[0].IsExported() {
			return "", Evidence{}, false
		}
		key := field.Names[0].Name
		if field.Tag != nil {
			tag, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				return "", Evidence{}, false
			}
			if override, exists := reflect.StructTag(tag).Lookup("json"); exists {
				text, _, _ := strings.Cut(override, ",")
				if text == "-" || (text != "" && !storeRoleLabel.MatchString(text)) {
					return "", Evidence{}, false
				}
				if text != "" {
					key = text
				}
			}
		}
		if !storeRoleLabel.MatchString(key) {
			return "", Evidence{}, false
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			return "", Evidence{}, false
		}
		seen[folded] = true
		if field.Names[0].Name == role {
			jsonField, evidence = key, detectionEvidence(p, field)
		}
	}
	return jsonField, evidence, jsonField != ""
}

func delegatedFixedString(pkg packageSyntax, p parsed, expr ast.Expr) (string, Evidence, bool) {
	if value, ok := literalString(expr); ok && value != "" {
		return value, detectionEvidence(p, expr), true
	}
	id, ok := expr.(*ast.Ident)
	if !ok || (id.Obj != nil && id.Obj.Kind != ast.Con) || p.imports[id.Name] != "" {
		return "", Evidence{}, false
	}
	var matched *ast.Object
	var definition parsed
	for _, file := range pkg.files {
		object := file.tree.Scope.Lookup(id.Name)
		if object == nil {
			continue
		}
		if matched != nil || object.Kind != ast.Con || (id.Obj != nil && id.Obj != object) {
			return "", Evidence{}, false
		}
		matched, definition = object, file
	}
	if matched == nil {
		return "", Evidence{}, false
	}
	spec, ok := matched.Decl.(*ast.ValueSpec)
	if !ok || len(spec.Names) != len(spec.Values) {
		return "", Evidence{}, false
	}
	for i, name := range spec.Names {
		if name.Obj == matched {
			value, ok := literalString(spec.Values[i])
			return value, detectionEvidence(definition, spec.Values[i]), ok && value != ""
		}
	}
	return "", Evidence{}, false
}

func delegatedJSONRead(pkg packageSyntax, loader ruleFunction, context string) (*ast.CallExpr, string, *ast.CallExpr, []Evidence) {
	parameters := loader.fn.Type.Params.List
	if len(parameters) != 2 || len(parameters[0].Names) != 1 || len(parameters[1].Names) != 1 {
		return nil, "", nil, nil
	}
	steps := loader.fn.Body.List
	if len(steps) != 5 && len(steps) != 6 {
		return nil, "", nil, nil
	}
	var guards []Evidence
	receiver := loader.fn.Recv.List[0].Names[0]
	start := len(steps) - 5
	read, ids := delegatedAssignedCall(steps[start], 2)
	if read == nil || len(read.Args) != 1 || !sameID211(read.Args[0], parameters[0].Names[0]) {
		return nil, "", nil, nil
	}
	method, ok := read.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, "", nil, nil
	}
	store, ok := method.X.(*ast.SelectorExpr)
	if !ok || !directDelegatedContext(store.X, receiver, context) {
		return nil, "", nil, nil
	}
	if start != 0 {
		nilStore, ok := steps[0].(*ast.IfStmt)
		if !ok || nilStore.Init != nil || !delegatedLoadReturn(pkg, loader.p, nilStore, nil, false) {
			return nil, "", nil, nil
		}
		compare, ok := nilStore.Cond.(*ast.BinaryExpr)
		matches := func(expr ast.Expr) bool {
			sel, ok := expr.(*ast.SelectorExpr)
			return ok && sel.Sel.Name == store.Sel.Name && directDelegatedContext(sel.X, receiver, context)
		}
		if !ok || compare.Op != token.EQL || !(matches(compare.X) && nilLiteral(compare.Y) || matches(compare.Y) && nilLiteral(compare.X)) {
			return nil, "", nil, nil
		}
		guards = append(guards, detectionEvidence(loader.p, nilStore))
	}
	readError := delegatedReject(steps[start+1], ids[1])
	empty, ok := steps[start+2].(*ast.IfStmt)
	if readError == nil || readError.Init != nil || !delegatedLoadReturn(pkg, loader.p, readError, ids[1], false) ||
		!ok || empty.Init != nil || !delegatedEmptyRecord(empty.Cond, ids[0]) || !delegatedLoadReturn(pkg, loader.p, empty, nil, true) {
		return nil, "", nil, nil
	}
	decodeError, ok := steps[start+3].(*ast.IfStmt)
	if !ok {
		return nil, "", nil, nil
	}
	decode, decodeIDs := delegatedAssignedCall(decodeError.Init, 1)
	if decode == nil || loader.p.symbol(decode.Fun) != "encoding/json.Unmarshal" || len(decode.Args) != 2 ||
		!sameID211(decode.Args[0], ids[0]) || !sameID211(decode.Args[1], parameters[1].Names[0]) ||
		delegatedReject(decodeError, decodeIDs[0]) == nil || !delegatedLoadReturn(pkg, loader.p, decodeError, decodeIDs[0], false) {
		return nil, "", nil, nil
	}
	ret, ok := steps[start+4].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !delegatedBoolean(ret.Results[0], "true") || !nilLiteral(ret.Results[1]) {
		return nil, "", nil, nil
	}
	for _, step := range []*ast.IfStmt{readError, empty, decodeError} {
		guards = append(guards, detectionEvidence(loader.p, step))
	}
	return read, store.Sel.Name, decode, guards
}

func delegatedLoadReturn(pkg packageSyntax, p parsed, branch *ast.IfStmt, checked *ast.Ident, missing bool) bool {
	if branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !delegatedBoolean(ret.Results[0], "false") {
		return false
	}
	if missing {
		return nilLiteral(ret.Results[1])
	}
	return delegatedNonNilError(pkg, p, ret.Results[1], checked, 0)
}

func delegatedBoolean(expression ast.Expr, value string) bool {
	id, ok := expression.(*ast.Ident)
	return ok && id.Obj == nil && id.Name == value
}

func delegatedEmptyRecord(expr ast.Expr, raw *ast.Ident) bool {
	compare, ok := expr.(*ast.BinaryExpr)
	if !ok || compare.Op != token.EQL {
		return false
	}
	length := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() || len(call.Args) != 1 || !sameID211(call.Args[0], raw) {
			return false
		}
		fn, ok := call.Fun.(*ast.Ident)
		return ok && fn.Obj == nil && fn.Name == "len"
	}
	zero := func(e ast.Expr) bool {
		n, ok := numericLiteral(e)
		return ok && n == 0
	}
	return length(compare.X) && zero(compare.Y) || length(compare.Y) && zero(compare.X)
}
