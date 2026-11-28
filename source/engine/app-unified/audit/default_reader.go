package audit

import (
	"go/ast"
	"go/token"
	"path"
	"strings"
)

func qualifiedPointer(module string, pkgs map[string]packageSyntax, pkg packageSyntax, field localField, targetPath, typ string) bool {
	star, ok := field.decl.Type.(*ast.StarExpr)
	if !ok || typ == "" {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != typ {
		return false
	}
	alias, ok := sel.X.(*ast.Ident)
	return ok && alias.Obj == nil && callableLocalImports(module, field.file, pkg, pkgs)[alias.Name].path == targetPath
}

func wiringType(module string, pkgs map[string]packageSyntax, pkg packageSyntax, file parsed, expr ast.Expr) (packageSyntax, *ast.TypeSpec) {
	name, ok := expr.(*ast.Ident)
	if !ok {
		sel, qualified := expr.(*ast.SelectorExpr)
		if !qualified {
			return packageSyntax{}, nil
		}
		alias, ok := sel.X.(*ast.Ident)
		if !ok || alias.Obj != nil {
			return packageSyntax{}, nil
		}
		pkg = callableLocalImports(module, file, pkg, pkgs)[alias.Name].pkg
		name = sel.Sel
	}
	_, spec := localNamedType(pkg, name.Name)
	return pkg, spec
}

func wiringSignature(module string, pkgs map[string]packageSyntax, pkg packageSyntax, file parsed, fn *ast.FuncType) string {
	var parts []string
	for _, list := range []*ast.FieldList{fn.Params, fn.Results} {
		parts = append(parts, "|")
		if list == nil {
			continue
		}
		for _, field := range list.List {
			expr := field.Type
			prefix := ""
			if a, ok := expr.(*ast.ArrayType); ok && a.Len == nil {
				prefix = "[]"
				expr = a.Elt
			}
			owner, spec := wiringType(module, pkgs, pkg, file, expr)
			var key string
			if spec != nil {
				key = path.Dir(owner.files[0].f.Path) + ":" + spec.Name.Name
			} else {
				id, ok := expr.(*ast.Ident)
				if !ok || id.Obj != nil || !strings.Contains(" string bool byte error int uint64 ", " "+id.Name+" ") {
					return ""
				}
				for _, f := range pkg.files {
					if f.tree.Scope.Lookup(id.Name) != nil {
						return ""
					}
				}
				key = id.Name
			}
			parts = append(parts, prefix+key)
			for i := 1; i < len(field.Names); i++ {
				parts = append(parts, prefix+key)
			}
		}
	}
	return strings.Join(parts, " ")
}

// The two forms describe an SDK result used by a direct return, or read by
// an assignment and then passed to an account conversion after an error guard.
func upstreamRead(fn selectedLocalFunc, factory *adapterFactory, sdk *PackageSDKInterface) (*ast.CallExpr, string) {
	body := fn.decl.Body.List
	var call *ast.CallExpr
	if len(body) == 1 {
		call = singleReturnCall(fn.decl)
	} else if len(body) == 3 {
		a, ok := body[0].(*ast.AssignStmt)
		test, okTest := body[1].(*ast.IfStmt)
		ret, okRet := body[2].(*ast.ReturnStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 || !okTest || test.Init != nil || test.Else != nil || len(test.Body.List) != 1 || !okRet || len(ret.Results) != 1 {
			return nil, ""
		}
		val, vOK := a.Lhs[0].(*ast.Ident)
		err, eOK := a.Lhs[1].(*ast.Ident)
		cond, cOK := test.Cond.(*ast.BinaryExpr)
		bad, bOK := test.Body.List[0].(*ast.ReturnStmt)
		conv, rOK := ret.Results[0].(*ast.CallExpr)
		if !vOK || !eOK || val.Obj == nil || err.Obj == nil || !cOK || cond.Op != token.NEQ || !sameID211(cond.X, err) || !namedBuiltinR03(cond.Y, "nil") || !bOK || len(bad.Results) != 2 || !namedBuiltinR03(bad.Results[0], "nil") || !sameID211(bad.Results[1], err) || !rOK || len(conv.Args) != 1 || !sameID211(conv.Args[0], val) {
			return nil, ""
		}
		sel, ok := conv.Fun.(*ast.SelectorExpr)
		if !ok {
			return nil, ""
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Obj != receiverName(fn.decl) || localNamedFunction(factory.pkg, sel.Sel.Name, factory.concrete).decl == nil {
			return nil, ""
		}
		call, _ = a.Rhs[0].(*ast.CallExpr)
	}
	if call == nil || call.Ellipsis.IsValid() {
		return nil, ""
	}
	_, method := receiverFieldCall(call, receiverName(fn.decl), factory.field)
	switch method {
	case "Sender", "GetState", "GetStateByte", "GetStateFromKeyByte":
	default:
		return nil, ""
	}
	params := ordinaryParams(fn.decl)
	if sdk.Methods[method] == "" || len(call.Args) != len(params) || (method == "Sender" && len(params) != 0) {
		return nil, ""
	}
	if method != "Sender" {
		want := map[string]string{"GetStateFromKeyByte": "| string | []byte error", "GetStateByte": "| string string | []byte error", "GetState": "| string string | string error"}
		signature, ok := builtinSignature(fn.decl.Type, factory.pkg)
		if len(body) != 1 || !ok || strings.Join(signature, " ") != want[method] {
			return nil, ""
		}
	}
	for i, arg := range call.Args {
		if !sameID211(arg, params[i]) {
			return nil, ""
		}
	}
	return call, method
}

func fieldActivity(pkg packageSyntax, typ, field, method string, arity int) (uses, replacements []Evidence) {
	for _, file := range pkg.files {
		for _, decl := range file.tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || receiverType(fn) != typ {
				continue
			}
			receiver := receiverName(fn)
			if receiver == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.FuncLit:
					return false
				case *ast.CallExpr:
					_, called := receiverFieldCall(v, receiver, field)
					if called == method && !v.Ellipsis.IsValid() && len(v.Args) == arity {
						uses = append(uses, detectionEvidence(file, v))
					}
				case *ast.AssignStmt:
					for _, lhs := range v.Lhs {
						sel, ok := lhs.(*ast.SelectorExpr)
						if !ok || sel.Sel.Name != field {
							continue
						}
						id, ok := sel.X.(*ast.Ident)
						if ok && id.Obj == receiver {
							replacements = append(replacements, detectionEvidence(file, v))
						}
					}
				}
				return true
			})
		}
	}
	return
}

func interfaceReaders(module string, pkgs map[string]packageSyntax, pkg packageSyntax, field localField, ctor selectedLocalFunc,
	param *ast.Field, typ, key string, init ast.Node, provider *adapterFactory, chain []Evidence, sdk *PackageSDKInterface) []DefaultReader {
	ifacePkg, decl := wiringType(module, pkgs, pkg, field.file, field.decl.Type)
	_, paramDecl := wiringType(module, pkgs, pkg, ctor.file, param.Type)
	if decl == nil || decl != paramDecl {
		return nil
	}
	iface, ok := decl.Type.(*ast.InterfaceType)
	if !ok {
		return nil
	}
	interfaceFile, _ := localNamedType(ifacePkg, decl.Name.Name)
	var rows []DefaultReader
	for _, member := range iface.Methods.List {
		if len(member.Names) != 1 {
			continue
		}
		name := member.Names[0].Name
		signature, ok := member.Type.(*ast.FuncType)
		fn := localNamedFunction(provider.pkg, name, provider.concrete)
		if !ok || fn.decl == nil {
			continue
		}
		methodType := wiringSignature(module, pkgs, ifacePkg, interfaceFile, signature)
		if methodType == "" || methodType != wiringSignature(module, pkgs, provider.pkg, fn.file, fn.decl.Type) {
			continue
		}
		read, sdkMethod := upstreamRead(fn, provider, sdk)
		if read == nil {
			continue
		}
		uses, writes := fieldActivity(pkg, typ, key, name, signature.Params.NumFields())
		if len(uses) == 0 {
			continue
		}
		row := DefaultReader{Consumer: typ, Field: key, Method: name, SDKMethod: sdkMethod, SDKSignature: sdk.Methods[sdkMethod],
			InterfaceSHA: sdk.InterfaceSHA, Construction: withStep(chain, detectionEvidence(ctor.file, init), detectionEvidence(field.file, field.decl)),
			Interface: detectionEvidence(interfaceFile, member), Implementation: detectionEvidence(fn.file, fn.decl),
			Read: detectionEvidence(fn.file, read), ResultHandling: "DIRECT_SDK_RETURN", Uses: uses, ReplacementSites: writes}
		if len(fn.decl.Body.List) == 3 {
			ret := fn.decl.Body.List[2].(*ast.ReturnStmt)
			sel := ret.Results[0].(*ast.CallExpr).Fun.(*ast.SelectorExpr)
			conv := localNamedFunction(provider.pkg, sel.Sel.Name, provider.concrete)
			ev := detectionEvidence(conv.file, conv.decl)
			row.ResultHandling = "SDK_VALUE_PASSED_TO_CONVERSION"
			row.Conversion = &ev
		}
		rows = append(rows, row)
	}
	return rows
}

func readerFields(module string, pkgs map[string]packageSyntax, pkg packageSyntax, fn selectedLocalFunc, idx int,
	provider *adapterFactory, chain []Evidence, sdk *PackageSDKInterface, nested bool) []DefaultReader {
	typ := localConcretePointer(pkg, fn.decl)
	lit := factoryLiteral(fn, typ)
	params := ordinaryParams(fn.decl)
	if lit == nil || idx >= len(params) {
		return nil
	}
	id := params[idx]
	var param *ast.Field
	for _, f := range fn.decl.Type.Params.List {
		for _, n := range f.Names {
			if n == id {
				param = f
			}
		}
	}
	var rows []DefaultReader
	for _, e := range lit.Elts {
		pair, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := pair.Key.(*ast.Ident)
		if !ok {
			continue
		}
		field := structField(pkg, typ, key.Name)
		if field.decl == nil {
			continue
		}
		if sameID211(pair.Value, id) {
			rows = append(rows, interfaceReaders(module, pkgs, pkg, field, fn, param, typ, key.Name, pair, provider, chain, sdk)...)
			continue
		}
		call, ok := pair.Value.(*ast.CallExpr)
		if !nested || !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() || !sameID211(call.Args[0], id) {
			continue
		}
		name, ok := call.Fun.(*ast.Ident)
		if !ok {
			continue
		}
		next := localNamedFunction(pkg, name.Name, "")
		if next.decl == nil || (name.Obj != nil && name.Obj.Decl != next.decl) || len(ordinaryParams(next.decl)) != 1 {
			continue
		}
		star, ok := field.decl.Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		concrete, ok := star.X.(*ast.Ident)
		if !ok || concrete.Name != localConcretePointer(pkg, next.decl) {
			continue
		}
		rows = append(rows, readerFields(module, pkgs, pkg, next, 0, provider, withStep(chain, detectionEvidence(fn.file, pair)), sdk, false)...)
	}
	return rows
}

func withDefaultReaders(s Snapshot, prompt string, data interface{}, limit int) (string, interface{}) {
	input, ok := data.(map[string]interface{})
	if !ok || len(s.defaultReads) == 0 {
		return prompt, data
	}
	const scope = " Default SDK readers describe this source construction in a well-typed build while its fields retain their initialized values. Check replacement sites separately. A conversion receives the SDK result; principal equivalence, runtime selection, authority and successful reads require their own evidence."
	out := make(map[string]interface{}, len(input)+1)
	for k, v := range input {
		out[k] = v
	}
	out["default_sdk_readers"] = s.defaultReads
	if packageContextFits(prompt+scope, out, limit) {
		return prompt + scope, out
	}
	return prompt, data
}
