package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

const returnedSentinelOnly = "DISCOVERY_ERROR_SENTINEL_DECLARATION_ONLY"

// Match a single error declaration from the draft, then prove its meaning from
// the supplied package before using any source location other than the quote.
func sourceErrorSentinel(s Snapshot, raw ModelFinding) (Evidence, bool) {
	if raw.Category != "CM-G03" || distinctClaimWords.MatchString(raw.Reason+"\n"+raw.Preconditions+"\n"+raw.Suggestion) {
		return Evidence{}, false
	}
	quoted, err := parser.ParseFile(token.NewFileSet(), "draft.go", "package draft\n"+raw.Evidence.Quote, 0)
	if err != nil || len(quoted.Decls) != 1 {
		return Evidence{}, false
	}
	decl, ok := quoted.Decls[0].(*ast.GenDecl)
	if !ok || decl.Tok != token.VAR || len(decl.Specs) != 1 {
		return Evidence{}, false
	}
	name, pkg, msg, ok := newErrorLiteral(decl.Specs[0])
	if !ok || pkg.Name != "errors" || !positsLocalAsPackageVariable(localDeclarationScope{Name: name.Name}, raw.Reason) {
		return Evidence{}, false
	}
	_, files, parsed := sdkPathFunctions194(s)
	if !parsed || inspectVariableScope(files) == nil {
		return Evidence{}, false
	}
	var anchor Evidence
	var target *ast.Ident
	for _, file := range files {
		if file.imports["."] != "" || !unconditionalGoFile(file.file, file.fs.Position(file.tree.Package).Offset) ||
			strings.Contains(string(file.file.Data), "//go:linkname") {
			return Evidence{}, false
		}
		for _, imported := range file.imports {
			if imported == "unsafe" || imported == "C" {
				return Evidence{}, false
			}
		}
		obj := file.tree.Scope.Lookup(name.Name)
		if obj == nil {
			continue
		}
		spec, variable := obj.Decl.(*ast.ValueSpec)
		if !variable || obj.Kind != ast.Var || target != nil {
			return Evidence{}, false
		}
		declared, alias, actual, ok := newErrorLiteral(spec)
		if !ok || alias.Obj != nil || file.imports[alias.Name] != "errors" || declared.Name != name.Name || actual != msg {
			return Evidence{}, false
		}
		anchor, target = file.evidence(spec), declared
	}
	if target == nil || !onlyReturnedSentinel(files, target) {
		return Evidence{}, false
	}
	return anchor, true
}

func newErrorLiteral(n ast.Node) (*ast.Ident, *ast.Ident, string, bool) {
	spec, ok := n.(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 || spec.Type != nil ||
		spec.Names[0].Name == "_" || ast.IsExported(spec.Names[0].Name) {
		return nil, nil, "", false
	}
	call, ok := spec.Values[0].(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() || len(call.Args) != 1 {
		return nil, nil, "", false
	}
	sel, direct := call.Fun.(*ast.SelectorExpr)
	literal, stringLit := call.Args[0].(*ast.BasicLit)
	if !direct || sel.Sel.Name != "New" || !stringLit || literal.Kind != token.STRING {
		return nil, nil, "", false
	}
	pkg, direct := sel.X.(*ast.Ident)
	value, err := strconv.Unquote(literal.Value)
	return spec.Names[0], pkg, value, direct && err == nil
}

func onlyReturnedSentinel(files []*factUnit, target *ast.Ident) bool {
	for _, file := range files {
		returned := make(map[*ast.Ident]bool)
		ast.Inspect(file.tree, func(n ast.Node) bool {
			if ret, ok := n.(*ast.ReturnStmt); ok {
				for _, value := range ret.Results {
					if id, direct := value.(*ast.Ident); direct {
						returned[id] = true
					}
				}
			}
			return true
		})
		safe := true
		ast.Inspect(file.tree, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id != target && id.Name == target.Name &&
				(id.Obj == nil || id.Obj == target.Obj) && !returned[id] {
				safe = false
			}
			return safe
		})
		if !safe {
			return false
		}
	}
	return true
}
