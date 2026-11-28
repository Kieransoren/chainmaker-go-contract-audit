package audit

import (
	"go/ast"
	"go/token"
)

// Each receipt is conditional on the object constructed by the submitted main
// entry and on its receiver fields still holding those initialized values.
// It never establishes execution, a role, or the success of an SDK operation.
type DefaultReader struct {
	Consumer         string     `json:"consumer_type"`
	Field            string     `json:"interface_field"`
	Method           string     `json:"interface_method"`
	SDKMethod        string     `json:"sdk_method"`
	SDKSignature     string     `json:"sdk_signature"`
	InterfaceSHA     string     `json:"sdk_interface_sha256"`
	Construction     []Evidence `json:"construction_chain"`
	Interface        Evidence   `json:"interface_method_declaration"`
	Implementation   Evidence   `json:"adapter_method_declaration"`
	Read             Evidence   `json:"sdk_read"`
	ResultHandling   string     `json:"result_handling"`
	Conversion       *Evidence  `json:"conversion_declaration,omitempty"`
	Uses             []Evidence `json:"interface_read_sites"`
	ReplacementSites []Evidence `json:"direct_receiver_field_replacements,omitempty"`
}

type adapterFactory struct {
	pkg             packageSyntax
	concrete, field string
	chain           []Evidence
}

func oneNewLocal(stmt ast.Stmt) (*ast.Ident, ast.Expr) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Rhs) != 1 || len(a.Lhs) != 1 {
		return nil, nil
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	if !ok || id.Obj == nil || id.Obj.Decl != a {
		return nil, nil
	}
	return id, a.Rhs[0]
}

func addressLiteral(x ast.Expr, name string) *ast.CompositeLit {
	a, ok := x.(*ast.UnaryExpr)
	if !ok || a.Op != token.AND {
		return nil
	}
	lit, ok := a.X.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	id, ok := lit.Type.(*ast.Ident)
	if !ok || id.Name != name {
		return nil
	}
	return lit
}

// Only a direct return or a local literal immediately followed by its return
// binds the resulting fields. Other control flow has no default-value proof.
func factoryLiteral(fn selectedLocalFunc, name string) *ast.CompositeLit {
	body := fn.decl.Body.List
	if len(body) < 1 || len(body) > 2 {
		return nil
	}
	ret, ok := body[len(body)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	if len(body) == 1 {
		return addressLiteral(ret.Results[0], name)
	}
	id, x := oneNewLocal(body[0])
	if id == nil || !sameID211(ret.Results[0], id) {
		return nil
	}
	return addressLiteral(x, name)
}

func ordinaryParams(fn *ast.FuncDecl) []*ast.Ident {
	var ids []*ast.Ident
	for _, field := range fn.Type.Params.List {
		if len(field.Names) == 0 {
			return nil
		}
		if _, variadic := field.Type.(*ast.Ellipsis); variadic {
			return nil
		}
		ids = append(ids, field.Names...)
	}
	return ids
}

func inMainFactory(pkg packageSyntax) (selectedLocalFunc, []Evidence) {
	main := localNamedFunction(pkg, "main", "")
	if pkg.name != "main" || main.decl == nil || len(main.decl.Body.List) < 2 {
		return selectedLocalFunc{}, nil
	}
	id, create := oneNewLocal(main.decl.Body.List[0])
	local, ok := create.(*ast.CallExpr)
	if id == nil || !ok || len(local.Args) != 0 {
		return selectedLocalFunc{}, nil
	}
	name, ok := local.Fun.(*ast.Ident)
	if !ok {
		return selectedLocalFunc{}, nil
	}
	fn := localNamedFunction(pkg, name.Name, "")
	if fn.decl == nil || (name.Obj != nil && name.Obj.Decl != fn.decl) || len(fn.decl.Type.Params.List) != 0 {
		return selectedLocalFunc{}, nil
	}
	_, call := oneNewLocal(main.decl.Body.List[1])
	start, ok := call.(*ast.CallExpr)
	if !ok || len(start.Args) != 1 || !sameID211(start.Args[0], id) || !bootstrapImport(pkg, main.file, start.Fun, storeRoleSDK+"/sandbox", "Start") {
		return selectedLocalFunc{}, nil
	}
	return fn, []Evidence{detectionEvidence(main.file, local), detectionEvidence(main.file, start)}
}

func adapterCreated(module string, pkgs map[string]packageSyntax, pkg packageSyntax, f parsed, call *ast.CallExpr) *adapterFactory {
	if call == nil || len(call.Args) != 1 || !bootstrapImport(pkg, f, call.Args[0], storeRoleSDK+"/sdk", "Instance") {
		return nil
	}
	imp, fn := importedFunction(call, callableLocalImports(module, f, pkg, pkgs))
	if fn.decl == nil || len(fn.decl.Type.Params.List) != 1 {
		return nil
	}
	param := fn.decl.Type.Params.List[0]
	if len(param.Names) != 1 || !bootstrapImport(imp.pkg, fn.file, param.Type, storeRoleSDK+"/sdk", "SDKInterface") {
		return nil
	}
	typ := localConcretePointer(imp.pkg, fn.decl)
	lit := factoryLiteral(fn, typ)
	if lit == nil || len(lit.Elts) != 1 {
		return nil
	}
	pair, ok := lit.Elts[0].(*ast.KeyValueExpr)
	if !ok || !sameID211(pair.Value, param.Names[0]) {
		return nil
	}
	key, ok := pair.Key.(*ast.Ident)
	if !ok {
		return nil
	}
	field := structField(imp.pkg, typ, key.Name)
	if field.decl == nil || !bootstrapImport(imp.pkg, field.file, field.decl.Type, storeRoleSDK+"/sdk", "SDKInterface") {
		return nil
	}
	return &adapterFactory{imp.pkg, typ, key.Name, []Evidence{detectionEvidence(f, call), detectionEvidence(fn.file, pair)}}
}

// A changed local pointer, a captured pointer, or taking its address prevents
// attribution to the earlier allocation. Passing the value is conditional on
// the receipt's unchanged-fields premise.
func stableLocalBetween(fn *ast.FuncDecl, id *ast.Ident, end token.Pos) bool {
	ok := true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil || n.Pos() >= end || n.End() <= id.End() {
			return false
		}
		switch e := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range e.Lhs {
				if lhs != id && sameID211(lhs, id) {
					ok = false
				}
			}
		case *ast.UnaryExpr:
			if e.Op == token.AND && sameID211(e.X, id) {
				ok = false
			}
		case *ast.FuncLit:
			ast.Inspect(e, func(x ast.Node) bool {
				if v, yes := x.(*ast.Ident); yes && v.Obj == id.Obj {
					ok = false
				}
				return ok
			})
			return false
		}
		return ok
	})
	return ok
}

func withStep(old []Evidence, more ...Evidence) []Evidence {
	return append(append([]Evidence(nil), old...), more...)
}

func singleConstructionWrite(fn *ast.FuncDecl, local *ast.Ident, field string) bool {
	count := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		a, ok := n.(*ast.AssignStmt)
		if ok {
			for _, lhs := range a.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == field && sameID211(sel.X, local) {
					count++
				}
			}
		}
		return count <= 1
	})
	return count == 1
}

func attachDefaultReaders(module string, pkgs map[string]packageSyntax, views []auditPackage) {
	for _, entry := range views {
		app := pkgs[entry.directory]
		if entry.view.localSDKInterface == nil || !stableCallPackage(app) {
			continue
		}
		fn, launch := inMainFactory(app)
		if fn.decl == nil {
			continue
		}
		body := fn.decl.Body.List
		if len(body) < 3 {
			continue
		}
		ret, ok := body[len(body)-1].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		result, ok := ret.Results[0].(*ast.Ident)
		if !ok || result.Obj == nil {
			continue
		}
		root := localConcretePointer(app, fn.decl)
		if root == "" {
			continue
		}
		locals := map[*ast.Object]*adapterFactory{}
		var output *ast.Ident
		for _, stmt := range body[:len(body)-1] {
			id, expr := oneNewLocal(stmt)
			if id != nil {
				if id.Obj == result.Obj && addressLiteral(expr, root) != nil {
					output = id
				}
				if call, ok := expr.(*ast.CallExpr); ok {
					if provider := adapterCreated(module, pkgs, app, fn.file, call); provider != nil {
						locals[id.Obj] = provider
					}
				}
				continue
			}
			a, ok := stmt.(*ast.AssignStmt)
			if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 || output == nil || !stableLocalBetween(fn.decl, output, ret.Pos()) {
				continue
			}
			field, ok := a.Lhs[0].(*ast.SelectorExpr)
			call, invoke := a.Rhs[0].(*ast.CallExpr)
			if !ok || !invoke || call.Ellipsis.IsValid() || !sameID211(field.X, output) || !singleConstructionWrite(fn.decl, output, field.Sel.Name) {
				continue
			}
			imports := callableLocalImports(module, fn.file, app, pkgs)
			imp, consumer := importedFunction(call, imports)
			if consumer.decl == nil || len(call.Args) != len(ordinaryParams(consumer.decl)) {
				continue
			}
			dir, local := app.sourceImportDirectory(module, imp.path)
			if !local {
				continue
			}
			cType := localConcretePointer(imp.pkg, consumer.decl)
			rootField := structField(app, root, field.Sel.Name)
			if rootField.decl == nil || !qualifiedPointer(module, pkgs, app, rootField, imp.path, cType) {
				continue
			}
			for i, arg := range call.Args {
				value, ok := arg.(*ast.Ident)
				if !ok || locals[value.Obj] == nil {
					continue
				}
				declaring, _ := value.Obj.Decl.(*ast.AssignStmt)
				if declaring == nil {
					continue
				}
				original, _ := oneNewLocal(declaring)
				if original == nil || !stableLocalBetween(fn.decl, original, call.Pos()) {
					continue
				}
				provider := locals[value.Obj]
				chain := withStep(launch, provider.chain...)
				chain = withStep(chain, detectionEvidence(fn.file, a))
				for n := range views {
					v := &views[n]
					if v.directory == dir && v.view.localSDKInterface != nil {
						v.view.defaultReads = append(v.view.defaultReads, readerFields(module, pkgs, imp.pkg, consumer, i, provider, chain, v.view.localSDKInterface, true)...)
					}
				}
			}
		}
	}
}
