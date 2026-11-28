package audit

import (
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"
)

const localCallProofVersion = "local-package-call-source/1.0"

// LocalCallBinding binds a call and a declaration inside one stored module.
// Construction and declaration selection are source facts. Guard dominance,
// interface dispatch and the effects of executing the call remain open.
type LocalCallBinding struct {
	ErrorReturn *LocalErrorReturn `json:"checked_error_return,omitempty"`
	ID              string              `json:"id"`
	ImportPath      string              `json:"import_path"`
	Kind            string              `json:"kind"`
	Target          string              `json:"target"`
	Receiver        string              `json:"receiver,omitempty"`
	Import          Evidence            `json:"import_evidence"`
	Use             Evidence            `json:"call_evidence"`
	ReceiverOrigin  *Evidence           `json:"receiver_origin_evidence,omitempty"`
	Constructor     *Evidence           `json:"constructor_evidence,omitempty"`
	Declaration     Evidence            `json:"declaration_evidence"`
	EntryCases      []Evidence          `json:"enclosing_entry_cases,omitempty"`
	BranchTests     []LocalCallBranch   `json:"enclosing_branch_tests,omitempty"`
	ReceiverHelpers []LocalMethodHelper `json:"same_receiver_helpers,omitempty"`
}

type LocalMethodHelper struct {
	Call        Evidence `json:"call_evidence"`
	Declaration Evidence `json:"declaration_evidence"`
}

type LocalCallBranch struct {
	Test Evidence `json:"test"`
	Arm  string   `json:"arm"`
}

type localCallImport struct {
	path string
	decl *ast.ImportSpec
	pkg  packageSyntax
}

type selectedLocalFunc struct {
	file parsed
	decl *ast.FuncDecl
}

func stableCallPackage(pkg packageSyntax) bool {
	if !pkg.valid || len(pkg.files) == 0 {
		return false
	}
	for _, file := range pkg.files {
		if !unconditionalGoFile(file.f, file.set.Position(file.tree.Package).Offset) {
			return false
		}
		for _, group := range file.tree.Comments {
			for _, c := range group.List {
				if strings.HasPrefix(c.Text, "//go:linkname") || strings.HasPrefix(c.Text, "//line ") || strings.HasPrefix(c.Text, "/*line ") {
					return false
				}
			}
		}
		for _, imp := range file.tree.Imports {
			name, _ := strconv.Unquote(imp.Path.Value)
			if name == "C" || name == "unsafe" {
				return false
			}
		}
	}
	return true
}

func callableLocalImports(module string, p parsed, from packageSyntax, packages map[string]packageSyntax) map[string]localCallImport {
	counts := map[string]int{}
	possible := map[string]localCallImport{}
	for _, decl := range p.tree.Imports {
		name, err := strconv.Unquote(decl.Path.Value)
		if err != nil {
			return nil
		}
		dir, local := from.sourceImportDirectory(module, name)
		target := packages[dir]
		alias := path.Base(name)
		if local {
			alias = target.name
		}
		if decl.Name != nil {
			alias = decl.Name.Name
		}
		counts[alias]++
		if local && alias != "" && alias != "." && alias != "_" && stableCallPackage(target) {
			possible[alias] = localCallImport{name, decl, target}
		}
	}
	for alias := range possible {
		if counts[alias] != 1 {
			delete(possible, alias)
			continue
		}
		for _, file := range from.files {
			if file.tree.Scope.Lookup(alias) != nil {
				delete(possible, alias)
				break
			}
		}
	}
	return possible
}

func localNamedFunction(pkg packageSyntax, name, receiver string) selectedLocalFunc {
	var match selectedLocalFunc
	for _, file := range pkg.files {
		for _, item := range file.tree.Decls {
			fn, ok := item.(*ast.FuncDecl)
			if !ok || fn.Name.Name != name || receiverType(fn) != receiver || (fn.Recv == nil) != (receiver == "") {
				continue
			}
			if match.decl != nil || fn.Body == nil || fn.Type.TypeParams != nil {
				return selectedLocalFunc{}
			}
			match = selectedLocalFunc{file, fn}
		}
	}
	return match
}

func localConcretePointer(pkg packageSyntax, constructor *ast.FuncDecl) string {
	results := constructor.Type.Results
	if results == nil || len(results.List) != 1 || len(results.List[0].Names) != 0 {
		return ""
	}
	star, ok := results.List[0].Type.(*ast.StarExpr)
	if !ok {
		return ""
	}
	id, ok := star.X.(*ast.Ident)
	if !ok {
		return ""
	}
	_, d := localNamedType(pkg, id.Name)
	if d != nil {
		if _, ok := d.Type.(*ast.StructType); !ok {
			return ""
		}
		return id.Name
	}
	return ""
}

func importedFunction(call *ast.CallExpr, imports map[string]localCallImport) (localCallImport, selectedLocalFunc) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !sel.Sel.IsExported() {
		return localCallImport{}, selectedLocalFunc{}
	}
	alias, ok := sel.X.(*ast.Ident)
	if !ok || alias.Obj != nil {
		return localCallImport{}, selectedLocalFunc{}
	}
	imp := imports[alias.Name]
	return imp, localNamedFunction(imp.pkg, sel.Sel.Name, "")
}

func directConstructorReceiver(expr ast.Expr, before token.Pos) *ast.CallExpr {
	if call, ok := expr.(*ast.CallExpr); ok {
		return call
	}
	id, ok := expr.(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil
	}
	assignment, ok := id.Obj.Decl.(*ast.AssignStmt)
	if !ok || assignment.Tok != token.DEFINE || assignment.End() >= before || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return nil
	}
	declared, ok := assignment.Lhs[0].(*ast.Ident)
	if !ok || declared.Obj != id.Obj {
		return nil
	}
	call, _ := assignment.Rhs[0].(*ast.CallExpr)
	return call
}

func localReceiverHelpers(pkg packageSyntax, f selectedLocalFunc, receiver string) []LocalMethodHelper {
	if f.decl.Recv == nil || len(f.decl.Recv.List[0].Names) != 1 {
		return nil
	}
	obj := f.decl.Recv.List[0].Names[0].Obj
	if obj == nil {
		return nil
	}
	var rows []LocalMethodHelper
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if len(rows) == 4 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Obj != obj {
			return true
		}
		helper := localNamedFunction(pkg, sel.Sel.Name, receiver)
		if helper.decl != nil && helper.decl != f.decl && helper.decl.End()-helper.decl.Pos() <= 4096 {
			rows = append(rows, LocalMethodHelper{detectionEvidence(f.file, call), detectionEvidence(helper.file, helper.decl)})
		}
		return true
	})
	return rows
}

func localEntryEvidence(p parsed, fn *ast.FuncDecl, call *ast.CallExpr, labels map[ast.Expr]bool) (cases []Evidence, tests []LocalCallBranch) {
	if fn.Name.Name != "InvokeContract" || len(labels) == 0 {
		return nil, nil
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil || n.Pos() > call.Pos() || n.End() < call.End() {
			return false
		}
		switch item := n.(type) {
		case *ast.CaseClause:
			for _, expr := range item.List {
				if labels[expr] {
					cases = append(cases, detectionEvidence(p, expr))
				}
			}
		case *ast.IfStmt:
			if item.Cond.End()-item.Cond.Pos() > 160 {
				return true
			}
			if item.Body.Pos() <= call.Pos() && call.End() <= item.Body.End() {
				tests = append(tests, LocalCallBranch{detectionEvidence(p, item.Cond), "TRUE"})
			} else if item.Else != nil && item.Else.Pos() <= call.Pos() && call.End() <= item.Else.End() {
				tests = append(tests, LocalCallBranch{detectionEvidence(p, item.Cond), "FALSE"})
			}
		}
		return true
	})
	return cases, tests
}

func localCallBindings(module string, from packageSyntax, packages map[string]packageSyntax, sdk *PackageSDKInterface) ([]LocalCallBinding, []PackageAdapterBinding) {
	if !stableCallPackage(from) {
		return nil, nil
	}
	var rows []LocalCallBinding
	var adapters []PackageAdapterBinding
	for _, p := range from.files {
		imports := callableLocalImports(module, p, from, packages)
		if len(imports) == 0 {
			continue
		}
		labels := entryCaseSelectors(p)
		for _, item := range p.tree.Decls {
			fn, ok := item.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			branches := localErrorBranches(p, from, fn, sdk)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if len(rows) == 24 {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				row := LocalCallBinding{Kind: "IMPORTED_FUNCTION"}
				imp, chosen := importedFunction(call, imports)
				var origin *ast.CallExpr
				var constructor selectedLocalFunc
				var receiverExpression ast.Expr
				if chosen.decl == nil {
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !sel.Sel.IsExported() {
						return true
					}
					origin = directConstructorReceiver(sel.X, call.Pos())
					if origin == nil {
						return true
					}
					imp, chosen = importedFunction(origin, imports)
					if chosen.decl == nil {
						return true
					}
					row.Receiver = localConcretePointer(imp.pkg, chosen.decl)
					if row.Receiver == "" {
						return true
					}
					anchor := detectionEvidence(chosen.file, chosen.decl.Type)
					row.Kind, row.Constructor = "CONCRETE_CONSTRUCTOR_METHOD", &anchor
					at := detectionEvidence(p, origin)
					row.ReceiverOrigin = &at
					constructor = chosen
					receiverExpression = sel.X
					chosen = localNamedFunction(imp.pkg, sel.Sel.Name, row.Receiver)
				}
				if chosen.decl == nil || chosen.decl.End()-chosen.decl.Pos() > 4096 || call.End()-call.Pos() > 500 {
					return true
				}
				row.ImportPath, row.Target = imp.path, chosen.decl.Name.Name
				row.Import, row.Use, row.Declaration = detectionEvidence(p, imp.decl), detectionEvidence(p, call), detectionEvidence(chosen.file, chosen.decl)
				row.EntryCases, row.BranchTests = localEntryEvidence(p, fn, call, labels)
				row.ReceiverHelpers = localReceiverHelpers(imp.pkg, chosen, row.Receiver)
				if branch, found := branches[call]; found && row.Kind == "IMPORTED_FUNCTION" {
					if branch.HelperExits = helperErrorExits(imp.pkg, chosen); len(branch.HelperExits) > 0 {
						row.ErrorReturn = &branch
					}
				}
				row.ID = "lcall_" + Hash(JSON(row))[:32]
				rows = append(rows, row)
				if origin != nil && len(adapters) < 24 && stableConstructorUse(fn, receiverExpression) {
					linked := constructorAdapterBindings(p, from, imp.pkg, constructor, chosen, origin, row, sdk)
					if available := 24 - len(adapters); len(linked) > available {
						linked = linked[:available]
					}
					adapters = append(adapters, linked...)
				}
				return true
			})
		}
	}
	return append(rows, concreteFieldCalls(module, from, packages)...), adapters
}
