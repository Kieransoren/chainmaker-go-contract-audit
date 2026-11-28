package audit

import "go/ast"

const ClosedFlowPolicy217 = "closed-source-value-flow/1.2"

func globalMapDelete217(x *flowIndex211, helper factFunction) (string, string, Evidence, []Evidence, bool) {
	fn, u := helper.decl, helper.unit
	if x == nil || !x.strictBindings || x.names["delete"] != 0 || u.imports["delete"] != "" || fn.Body == nil || len(fn.Body.List) != 3 || !closedCallShape212(fn) {
		return "", "", Evidence{}, nil, false
	}
	param, ok := stringParameter211(fn)
	if !ok || param.Name == "_" {
		return "", "", Evidence{}, nil, false
	}
	stmt, ok := fn.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	call, ok := stmt.X.(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() || len(call.Args) != 2 {
		return "", "", Evidence{}, nil, false
	}
	builtin, ok := call.Fun.(*ast.Ident)
	if !ok || builtin.Name != "delete" || builtin.Obj != nil {
		return "", "", Evidence{}, nil, false
	}
	name, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	key, ok := literalString(call.Args[1])
	if !ok {
		return "", "", Evidence{}, nil, false
	}
	symbol, written, e, refs, valid := globalMapStatements211(x, helper, 1, []*ast.Ident{name})
	if !valid || symbol != name.Name || written != key {
		return "", "", Evidence{}, nil, false
	}
	refs = append(refs, u.evidence(call))
	return symbol, key, e, refs, true
}

func closedMapKind217(kind string) bool {
	return kind == "current_input_map_overwrite" || kind == "current_input_map_delete_overwrite"
}

func sourceFixPins217(s Snapshot) bool {
	for _, file := range s.Manifest.Files {
		if Hash(file.Data) != file.SHA256 {
			return false
		}
	}
	return true
}
