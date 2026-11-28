package audit

import "go/ast"

// Bind a direct call on a method receiver's declared concrete field.
// The declaration can be in a different file with different import names.
// The witness makes no claim about allocation, invocation, or runtime effects.
func concreteFieldCall(module string, packages map[string]packageSyntax, from packageSyntax, file parsed, enclosing *ast.FuncDecl, call *ast.CallExpr) (LocalCallBinding, bool) {
	if enclosing.Recv == nil || len(enclosing.Recv.List) != 1 || len(enclosing.Recv.List[0].Names) != 1 {
		return LocalCallBinding{}, false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !method.Sel.IsExported() || call.End()-call.Pos() > 500 {
		return LocalCallBinding{}, false
	}
	fieldUse, ok := method.X.(*ast.SelectorExpr)
	if !ok {
		return LocalCallBinding{}, false
	}
	root, ok := fieldUse.X.(*ast.Ident)
	if !ok || root.Obj == nil || root.Obj != enclosing.Recv.List[0].Names[0].Obj {
		return LocalCallBinding{}, false
	}
	field := structField(from, receiverType(enclosing), fieldUse.Sel.Name)
	if field.decl == nil {
		return LocalCallBinding{}, false
	}
	typ := field.decl.Type
	if ptr, ok := typ.(*ast.StarExpr); ok {
		typ = ptr.X
	}
	qualified, ok := typ.(*ast.SelectorExpr)
	if !ok || !qualified.Sel.IsExported() {
		return LocalCallBinding{}, false
	}
	alias, ok := qualified.X.(*ast.Ident)
	if !ok || alias.Obj != nil {
		return LocalCallBinding{}, false
	}
	imports := callableLocalImports(module, field.file, from, packages)
	target, ok := imports[alias.Name]
	if !ok {
		return LocalCallBinding{}, false
	}
	_, spec := localNamedType(target.pkg, qualified.Sel.Name)
	if spec == nil {
		return LocalCallBinding{}, false
	}
	if _, concrete := spec.Type.(*ast.StructType); !concrete {
		return LocalCallBinding{}, false
	}
	fn := localNamedFunction(target.pkg, method.Sel.Name, spec.Name.Name)
	if fn.decl == nil || fn.decl.End()-fn.decl.Pos() > 4096 {
		return LocalCallBinding{}, false
	}
	// This subset uses ordinary fixed arity calls. Multi-value and variadic
	// forms need more type information than a field declaration supplies.
	if call.Ellipsis.IsValid() || fn.decl.Type.Params.NumFields() != len(call.Args) {
		return LocalCallBinding{}, false
	}
	for _, param := range fn.decl.Type.Params.List {
		if _, variadic := param.Type.(*ast.Ellipsis); variadic {
			return LocalCallBinding{}, false
		}
	}
	origin := detectionEvidence(field.file, field.decl)
	row := LocalCallBinding{Kind: "CONCRETE_FIELD_METHOD", Receiver: spec.Name.Name, Target: method.Sel.Name,
		ImportPath: target.path, Import: detectionEvidence(field.file, target.decl), ReceiverOrigin: &origin,
		Use: detectionEvidence(file, call), Declaration: detectionEvidence(fn.file, fn.decl)}
	row.ID = "lcall_" + Hash(JSON(row))[:32]
	return row, true
}

func concreteFieldCalls(module string, from packageSyntax, packages map[string]packageSyntax) []LocalCallBinding {
	if !stableCallPackage(from) {
		return nil
	}
	var rows []LocalCallBinding
	for _, file := range from.files {
		for _, decl := range file.tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if _, nested := n.(*ast.FuncLit); nested || len(rows) >= 24 {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if ok {
					if row, ok := concreteFieldCall(module, packages, from, file, fn, call); ok {
						rows = append(rows, row)
					}
				}
				return true
			})
			if len(rows) >= 24 {
				return rows
			}
		}
	}
	return rows
}
