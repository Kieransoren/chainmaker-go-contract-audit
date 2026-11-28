package audit

import (
	"go/ast"
	"go/token"
	"path"
	"strconv"
)

const sandbox240SourceSHA = "66fcdd45ef144aab28f7a8c29c9e1d579c8eaf4a8c59d925a1e95908f7dd3cd4"

// PackageBootstrap binds a launcher to one concrete contract in submitted
// source. Package initialization and runtime execution remain separate.
type PackageBootstrap struct {
	CallBindingID  string           `json:"call_binding_id"`
	Contract       string           `json:"contract_type"`
	SDKVersion     string           `json:"sdk_version"`
	SDKInterface   string           `json:"sdk_interface_sha256"`
	SandboxSource  string           `json:"sandbox_source_sha256"`
	Launcher       Evidence         `json:"launcher_call"`
	Constructor    Evidence         `json:"contract_construction"`
	Adapter        Evidence         `json:"adapter_declaration"`
	SandboxCall    Evidence         `json:"sandbox_call"`
	ContractRoutes []BootstrapRoute `json:"contract_routes"`
}

type BootstrapRoute struct {
	Name        string   `json:"name"`
	Declaration Evidence `json:"declaration"`
}

func bootstrapMainCall(fn *ast.FuncDecl) *ast.CallExpr {
	if fn == nil || len(fn.Type.Params.List) != 0 || fn.Type.Results != nil || len(fn.Body.List) != 1 {
		return nil
	}
	switch statement := fn.Body.List[0].(type) {
	case *ast.ExprStmt:
		call, _ := statement.X.(*ast.CallExpr)
		return call
	case *ast.AssignStmt:
		if statement.Tok == token.ASSIGN && len(statement.Lhs) == 1 && len(statement.Rhs) == 1 &&
			namedBuiltinR03(statement.Lhs[0], "_") {
			call, _ := statement.Rhs[0].(*ast.CallExpr)
			return call
		}
	}
	return nil
}

func bootstrapImport(pkg packageSyntax, file parsed, expr ast.Expr, module, name string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Obj != nil {
		return false
	}
	for _, source := range pkg.files {
		if source.tree.Scope.Lookup(id.Name) != nil {
			return false
		}
	}
	count, match := 0, false
	for _, imp := range file.tree.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return false
		}
		alias := path.Base(importPath)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == id.Name {
			count++
			match = importPath == module
		}
	}
	return count == 1 && match
}

func emptyBootstrapLiteral(pkg packageSyntax, expr ast.Expr) string {
	if wrapped, ok := expr.(*ast.ParenExpr); ok {
		expr = wrapped.X
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok || len(literal.Elts) != 0 {
		return ""
	}
	id, ok := literal.Type.(*ast.Ident)
	if !ok {
		return ""
	}
	_, declaration := localNamedType(pkg, id.Name)
	if declaration == nil {
		return ""
	}
	if _, ok := declaration.Type.(*ast.StructType); !ok {
		return ""
	}
	return id.Name
}

func bootstrapRoutes(pkg packageSyntax, contract string) []BootstrapRoute {
	var routes []BootstrapRoute
	for _, name := range []string{"InitContract", "UpgradeContract", "InvokeContract"} {
		fn := localNamedFunction(pkg, name, contract)
		if fn.decl == nil || fn.decl.Type.Results == nil || len(fn.decl.Type.Results.List) != 1 {
			return nil
		}
		result := fn.decl.Type.Results.List[0]
		fields := fn.decl.Type.Params.List
		if len(result.Names) > 1 || !bootstrapImport(pkg, fn.file, result.Type, storeRoleSDK+"/pb/protogo", "Response") {
			return nil
		}
		if name == "InvokeContract" {
			if len(fields) != 1 || len(fields[0].Names) > 1 || !namedBuiltinR03(fields[0].Type, "string") {
				return nil
			}
		} else if len(fields) != 0 {
			return nil
		}
		routes = append(routes, BootstrapRoute{name, detectionEvidence(fn.file, fn.decl.Type)})
	}
	return routes
}

func bootstrapForwarder(pkg packageSyntax, adapter string, method string) (selectedLocalFunc, *ast.CallExpr) {
	fn := localNamedFunction(pkg, method, adapter)
	if fn.decl == nil || !errorResultR03(fn.decl.Type) ||
		len(fn.decl.Type.Params.List) != 1 {
		return selectedLocalFunc{}, nil
	}
	receiver := fn.decl.Recv.List[0].Type
	if _, direct := receiver.(*ast.Ident); !direct {
		return selectedLocalFunc{}, nil
	}
	param := fn.decl.Type.Params.List[0]
	call := singleReturnCall(fn.decl)
	if len(param.Names) != 1 || param.Names[0].Obj == nil ||
		!bootstrapImport(pkg, fn.file, param.Type, storeRoleSDK+"/sdk", "Contract") ||
		call == nil || call.Ellipsis.IsValid() || len(call.Args) != 1 || !sameID211(call.Args[0], param.Names[0]) ||
		!bootstrapImport(pkg, fn.file, call.Fun, storeRoleSDK+"/sandbox", "Start") {
		return selectedLocalFunc{}, nil
	}
	return fn, call
}

func localPackageBootstrap(module string, from packageSyntax, packages map[string]packageSyntax,
	sdk *PackageSDKInterface, bindings []LocalCallBinding) *PackageBootstrap {
	if from.name != "main" || !stableCallPackage(from) || sdk == nil ||
		sdk.Version != "v2.4.0" || sdk.InterfaceSHA != sdkInterface240SHA {
		return nil
	}
	main := localNamedFunction(from, "main", "")
	call := bootstrapMainCall(main.decl)
	if call == nil || len(call.Args) != 0 {
		return nil
	}
	imp, start := importedFunction(call, callableLocalImports(module, main.file, from, packages))
	if start.decl == nil || !errorResultR03(start.decl.Type) || len(start.decl.Type.Params.List) != 0 {
		return nil
	}
	for _, file := range imp.pkg.files {
		if file.tree.Scope.Lookup("string") != nil || file.tree.Scope.Lookup("error") != nil {
			return nil
		}
	}
	entry := singleReturnCall(start.decl)
	if entry == nil || entry.Ellipsis.IsValid() || len(entry.Args) != 1 {
		return nil
	}
	target, targetOK := entry.Fun.(*ast.SelectorExpr)
	address, addressOK := entry.Args[0].(*ast.UnaryExpr)
	if !targetOK || !addressOK || address.Op != token.AND {
		return nil
	}
	adapter, contract := emptyBootstrapLiteral(imp.pkg, target.X), emptyBootstrapLiteral(imp.pkg, address.X)
	if adapter == "" || contract == "" {
		return nil
	}
	forward, sandbox := bootstrapForwarder(imp.pkg, adapter, target.Sel.Name)
	if sandbox == nil {
		return nil
	}
	routes := bootstrapRoutes(imp.pkg, contract)
	if len(routes) != 3 {
		return nil
	}
	launcher := detectionEvidence(main.file, call)
	for _, binding := range bindings {
		if binding.Kind == "IMPORTED_FUNCTION" && binding.Use == launcher &&
			binding.ImportPath == imp.path && binding.Target == start.decl.Name.Name {
			return &PackageBootstrap{
				CallBindingID: binding.ID, Contract: contract, SDKVersion: sdk.Version, SDKInterface: sdk.InterfaceSHA,
				SandboxSource: sandbox240SourceSHA, Launcher: launcher, Constructor: detectionEvidence(start.file, address),
				Adapter: detectionEvidence(forward.file, forward.decl), SandboxCall: detectionEvidence(forward.file, sandbox),
				ContractRoutes: routes,
			}
		}
	}
	return nil
}
