package audit

import (
	"go/ast"
	"go/token"
	"reflect"
	"strings"
)

// PackageAdapterBinding describes the constructor's interface initializer and
// matching source method. It is not a proof of runtime dispatch or ledger effects.
type PackageAdapterBinding struct {
	CallBindingID  string             `json:"call_binding_id"`
	Field          string             `json:"interface_field"`
	Interface      Evidence           `json:"interface_declaration"`
	Initializer    Evidence           `json:"field_initializer"`
	Argument       Evidence           `json:"constructor_argument"`
	HelperCall     *Evidence          `json:"helper_call,omitempty"`
	InterfaceCall  Evidence           `json:"interface_call"`
	Implementation Evidence           `json:"implementation_declaration"`
	SDKForward     *PackageSDKForward `json:"sdk_forward,omitempty"`
}

type PackageSDKForward struct {
	Method       string   `json:"method"`
	InterfaceSHA string   `json:"interface_sha256"`
	Signature    string   `json:"signature"`
	Binding      Evidence `json:"sdk_instance_binding"`
	Delegate     Evidence `json:"delegate_call"`
}

type localField struct {
	file parsed
	decl *ast.Field
}

func localNamedType(pkg packageSyntax, name string) (parsed, *ast.TypeSpec) {
	var found *ast.TypeSpec
	var file parsed
	for _, p := range pkg.files {
		obj := p.tree.Scope.Lookup(name)
		if obj == nil {
			continue
		}
		d, ok := obj.Decl.(*ast.TypeSpec)
		if !ok || found != nil || d.Assign.IsValid() || d.TypeParams != nil {
			return parsed{}, nil
		}
		found, file = d, p
	}
	return file, found
}

func structField(pkg packageSyntax, typ, field string) localField {
	file, spec := localNamedType(pkg, typ)
	if spec == nil {
		return localField{}
	}
	st, ok := spec.Type.(*ast.StructType)
	if !ok {
		return localField{}
	}
	var found *ast.Field
	for _, f := range st.Fields.List {
		for _, name := range f.Names {
			if name.Name == field {
				if found != nil {
					return localField{}
				}
				found = f
			}
		}
	}
	return localField{file, found}
}

func singleReturnCall(fn *ast.FuncDecl) *ast.CallExpr {
	if fn.Body == nil || len(fn.Body.List) != 1 {
		return nil
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	call, _ := ret.Results[0].(*ast.CallExpr)
	return call
}

func boundConstructorField(ctor selectedLocalFunc, receiver string) (string, string, *ast.KeyValueExpr) {
	params := ctor.decl.Type.Params.List
	if len(params) != 1 || len(params[0].Names) != 1 || len(ctor.decl.Body.List) != 1 {
		return "", "", nil
	}
	iface, ok := params[0].Type.(*ast.Ident)
	if !ok {
		return "", "", nil
	}
	ret, ok := ctor.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return "", "", nil
	}
	address, ok := ret.Results[0].(*ast.UnaryExpr)
	if !ok || address.Op != token.AND {
		return "", "", nil
	}
	literal, ok := address.X.(*ast.CompositeLit)
	if !ok || len(literal.Elts) != 1 {
		return "", "", nil
	}
	typ, ok := literal.Type.(*ast.Ident)
	if !ok || typ.Name != receiver {
		return "", "", nil
	}
	pair, ok := literal.Elts[0].(*ast.KeyValueExpr)
	if !ok {
		return "", "", nil
	}
	key, okKey := pair.Key.(*ast.Ident)
	value, okValue := pair.Value.(*ast.Ident)
	parameter := params[0].Names[0]
	if !okKey || !okValue || key.IsExported() || parameter.Obj == nil || value.Obj != parameter.Obj {
		return "", "", nil
	}
	return key.Name, iface.Name, pair
}

func builtinSignature(fn *ast.FuncType, pkg packageSyntax) ([]string, bool) {
	var signature []string
	for _, group := range []*ast.FieldList{fn.Params, fn.Results} {
		signature = append(signature, "|")
		if group == nil {
			continue
		}
		for _, field := range group.List {
			typ := field.Type
			prefix := ""
			if array, ok := typ.(*ast.ArrayType); ok && array.Len == nil {
				typ, prefix = array.Elt, "[]"
			}
			id, ok := typ.(*ast.Ident)
			if !ok || id.Obj != nil || !strings.Contains(" string byte bool error int uint int64 uint64 ", " "+id.Name+" ") {
				return nil, false
			}
			for _, p := range pkg.files {
				if p.tree.Scope.Lookup(id.Name) != nil {
					return nil, false
				}
			}
			if len(field.Names) == 0 {
				signature = append(signature, prefix+id.Name)
			}
			for range field.Names {
				signature = append(signature, prefix+id.Name)
			}
		}
	}
	return signature, true
}

type adapterMethod struct {
	decl *ast.Field
	impl selectedLocalFunc
}

func concreteAdapterMethods(iface *ast.InterfaceType, source, target packageSyntax, concrete string) map[string]adapterMethod {
	methods := map[string]adapterMethod{}
	for _, field := range iface.Methods.List {
		if len(field.Names) != 1 || !field.Names[0].IsExported() {
			return nil
		}
		name := field.Names[0].Name
		fn, ok := field.Type.(*ast.FuncType)
		impl := localNamedFunction(source, name, concrete)
		if !ok || methods[name].decl != nil || impl.decl == nil || impl.decl.End()-impl.decl.Pos() > 4096 {
			return nil
		}
		// The constructor passes a value, so a pointer-only method is ineligible.
		if _, pointer := impl.decl.Recv.List[0].Type.(*ast.StarExpr); pointer {
			return nil
		}
		a, aOK := builtinSignature(fn, target)
		b, bOK := builtinSignature(impl.decl.Type, source)
		if !aOK || !bOK || !reflect.DeepEqual(a, b) {
			return nil
		}
		methods[name] = adapterMethod{field, impl}
	}
	return methods
}

func receiverName(fn *ast.FuncDecl) *ast.Object {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return nil
	}
	return fn.Recv.List[0].Names[0].Obj
}

func receiverFieldCall(call *ast.CallExpr, receiver *ast.Object, match string) (field, method string) {
	methodSel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || receiver == nil {
		return "", ""
	}
	fieldSel, ok := methodSel.X.(*ast.SelectorExpr)
	if !ok || (match != "" && fieldSel.Sel.Name != match) {
		return "", ""
	}
	id, ok := fieldSel.X.(*ast.Ident)
	if !ok || id.Obj != receiver {
		return "", ""
	}
	return fieldSel.Sel.Name, methodSel.Sel.Name
}

func stableConstructorUse(fn *ast.FuncDecl, expression ast.Expr) bool {
	if _, ok := expression.(*ast.CallExpr); ok {
		return true
	}
	id, ok := expression.(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	assignment, ok := id.Obj.Decl.(*ast.AssignStmt)
	if !ok || len(assignment.Lhs) != 1 {
		return false
	}
	uses, allowed := map[ast.Node]bool{}, map[ast.Node]bool{assignment.Lhs[0]: true}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if node.Obj == id.Obj {
				uses[node] = true
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				allowed[sel.X] = true
			}
		}
		return true
	})
	for use := range uses {
		if !allowed[use] {
			return false
		}
	}
	return true
}

func adapterFieldHasOnlyMemberCalls(pkg packageSyntax, name string) bool {
	for _, file := range pkg.files {
		// Any other selector use could replace or leak the constructor's field.
		uses, calls := map[*ast.SelectorExpr]bool{}, map[*ast.SelectorExpr]bool{}
		ast.Inspect(file.tree, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.SelectorExpr:
				if n.Sel.Name == name {
					uses[n] = true
				}
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
					if recv, ok := sel.X.(*ast.SelectorExpr); ok {
						calls[recv] = true
					}
				}
			}
			return true
		})
		for use := range uses {
			if !calls[use] {
				return false
			}
		}
	}
	return true
}

func isSDKSelector(p parsed, expr ast.Expr, symbol string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != symbol {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && factImports(p.tree)[id.Name] == storeRoleSDK+"/sdk"
}

func sdkDelegate(p parsed, literal *ast.CompositeLit, pkg packageSyntax, typ string, f selectedLocalFunc, sdk *PackageSDKInterface) *PackageSDKForward {
	if sdk == nil || len(literal.Elts) != 1 {
		return nil
	}
	call := singleReturnCall(f.decl)
	if call == nil {
		return nil
	}
	field, method := receiverFieldCall(call, receiverName(f.decl), "")
	signature := sdk.Methods[method]
	if field == "" || signature == "" {
		return nil
	}
	pair, ok := literal.Elts[0].(*ast.KeyValueExpr)
	if !ok {
		return nil
	}
	key, ok := pair.Key.(*ast.Ident)
	if !ok || key.Name != field || !isSDKSelector(p, pair.Value, "Instance") {
		return nil
	}
	declaration := structField(pkg, typ, field)
	if declaration.decl == nil || !isSDKSelector(declaration.file, declaration.decl.Type, "SDKInterface") {
		return nil
	}
	var parameters []*ast.Ident
	for _, param := range f.decl.Type.Params.List {
		parameters = append(parameters, param.Names...)
	}
	if len(parameters) != len(call.Args) || call.Ellipsis.IsValid() {
		return nil
	}
	for i, arg := range call.Args {
		id, ok := arg.(*ast.Ident)
		if !ok || id.Obj == nil || id.Obj != parameters[i].Obj {
			return nil
		}
	}
	return &PackageSDKForward{Method: method, InterfaceSHA: sdk.InterfaceSHA, Signature: signature,
		Binding: detectionEvidence(p, pair), Delegate: detectionEvidence(f.file, call)}
}

func constructorAdapterBindings(p parsed, from, imported packageSyntax, ctor, method selectedLocalFunc, origin *ast.CallExpr, binding LocalCallBinding, sdk *PackageSDKInterface) []PackageAdapterBinding {
	if len(origin.Args) != 1 || origin.Ellipsis.IsValid() {
		return nil
	}
	field, name, fieldInit := boundConstructorField(ctor, binding.Receiver)
	if fieldInit == nil || !adapterFieldHasOnlyMemberCalls(imported, field) {
		return nil
	}
	decl := structField(imported, binding.Receiver, field)
	ifaceFile, ifaceSpec := localNamedType(imported, name)
	if decl.decl == nil || ifaceSpec == nil {
		return nil
	}
	fieldType, ok := decl.decl.Type.(*ast.Ident)
	iface, okIface := ifaceSpec.Type.(*ast.InterfaceType)
	literal, okLiteral := origin.Args[0].(*ast.CompositeLit)
	if !ok || fieldType.Name != name || !okIface || !okLiteral {
		return nil
	}
	concrete, ok := literal.Type.(*ast.Ident)
	if !ok {
		return nil
	}
	_, concreteSpec := localNamedType(from, concrete.Name)
	if concreteSpec == nil {
		return nil
	}
	if _, ok := concreteSpec.Type.(*ast.StructType); !ok {
		return nil
	}
	methods := concreteAdapterMethods(iface, from, imported, concrete.Name)
	if len(methods) == 0 {
		return nil
	}
	var rows []PackageAdapterBinding
	add := func(f selectedLocalFunc, via *Evidence) {
		ast.Inspect(f.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(rows) == 6 {
				return len(rows) != 6
			}
			_, member := receiverFieldCall(call, receiverName(f.decl), field)
			selected, ok := methods[member]
			if !ok {
				return true
			}
			rows = append(rows, PackageAdapterBinding{CallBindingID: binding.ID, Field: field,
				Interface: detectionEvidence(ifaceFile, selected.decl), Initializer: detectionEvidence(ctor.file, fieldInit),
				Argument: detectionEvidence(p, literal), HelperCall: via, InterfaceCall: detectionEvidence(f.file, call),
				Implementation: detectionEvidence(selected.impl.file, selected.impl.decl), SDKForward: sdkDelegate(p, literal, from, concrete.Name, selected.impl, sdk)})
			return true
		})
	}
	add(method, nil)
	for _, helper := range binding.ReceiverHelpers {
		for _, file := range imported.files {
			if file.f.Path != helper.Declaration.File {
				continue
			}
			for _, item := range file.tree.Decls {
				if fn, ok := item.(*ast.FuncDecl); ok && file.set.Position(fn.Pos()).Offset == helper.Declaration.Start {
					via := helper.Call
					add(selectedLocalFunc{file, fn}, &via)
				}
			}
		}
	}
	return rows
}
