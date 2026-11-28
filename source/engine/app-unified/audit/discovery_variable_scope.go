package audit

import (
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strings"
)

const localPackageScopeCheck = "LOCAL_DECLARATION_IS_NOT_PACKAGE_VARIABLE"

type localDeclarationScope struct {
	Name        string   `json:"name"`
	Declaration Evidence `json:"declaration"`
}

type sourceVariableScope struct {
	ledgerWrites map[Evidence]string
	Package      string   `json:"package"`
	Files        []string `json:"supplied_files"`
	PackageVars  []string `json:"package_vars"`
	Scope        string   `json:"scope"`
	localVarDecl []localDeclarationScope
}

func discoverySourceChecks(s *Snapshot) {
	functions, files, ok := sdkPathFunctions194(*s)
	var writes []discoveryWriteCheck
	if ok {
		writes = collectDiscoveryWriteChecks(*s, functions, files)
		s.discoveryVariableScope = inspectVariableScope(files)
		if s.discoveryVariableScope != nil {
			indexLedgerWrites(*s, functions, files, s.discoveryVariableScope)
			s.discoveryFixedRanges = collectDiscoveryFixedRanges(*s, functions, files)
		}
	}
	s.checkedSDKWrites = &writes
}

// Avoid projecting one package's scope onto files from another directory or
// package. The declaration inventory covers the supplied snapshot only.
func inspectVariableScope(files []*factUnit) *sourceVariableScope {
	if len(files) == 0 {
		return nil
	}
	name, dir := files[0].tree.Name.Name, path.Dir(files[0].file.Path)
	scope := &sourceVariableScope{Package: name, PackageVars: []string{},
		Scope: "Exact Go declaration scopes in these supplied files. Only package_vars are declared package variables. A local declaration, a struct field, or a ledger API does not itself declare package state. Imports, aliasing, other files and business durability are separate questions."}
	for _, file := range files {
		if file.tree.Name.Name != name || path.Dir(file.file.Path) != dir {
			return nil
		}
		scope.Files = append(scope.Files, file.file.Path)
		for _, decl := range file.tree.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, spec := range g.Specs {
				for _, n := range spec.(*ast.ValueSpec).Names {
					if n.Name != "_" {
						scope.PackageVars = append(scope.PackageVars, n.Name)
					}
				}
			}
		}
		ast.Inspect(file.tree, func(node ast.Node) bool {
			stmt, ok := node.(*ast.DeclStmt)
			if !ok {
				return true
			}
			g, ok := stmt.Decl.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR || len(g.Specs) != 1 {
				return true
			}
			v := g.Specs[0].(*ast.ValueSpec)
			if len(v.Names) == 1 && v.Names[0].Name != "_" {
				scope.localVarDecl = append(scope.localVarDecl, localDeclarationScope{v.Names[0].Name, file.evidence(stmt)})
			}
			return true
		})
	}
	return scope
}

func localScopeForCandidate(s Snapshot, f Finding) (localDeclarationScope, bool) {
	if f.Category == "CM-G03" && s.discoveryVariableScope != nil {
		for _, local := range s.discoveryVariableScope.localVarDecl {
			if local.Declaration.File == f.Evidence.File && f.Evidence.Start <= local.Declaration.Start && f.Evidence.End >= local.Declaration.End && strings.TrimSpace(f.Evidence.Quote) == local.Declaration.Quote {
				return local, true
			}
		}
	}
	return localDeclarationScope{}, false
}

func positsLocalAsPackageVariable(local localDeclarationScope, text string) bool {
	name := regexp.QuoteMeta(local.Name)
	english := regexp.MustCompile("(?i)^\\s*(?:the\\s+variable\\s+)?`?" + name + "`?\\s+is\\s+(?:an?\\s+)?(?:mutable\\s+)?(?:global\\s+variable|package(?:[- ]level)?\\s+(?:variable|state))\\b")
	chinese := regexp.MustCompile("^\\s*(?:变量\\s*)?`?" + name + "`?\\s*(?:是|为)\\s*(?:一个)?(?:包级|包范围|全局)(?:可变)?(?:变量|状态)")
	return english.MatchString(text) || chinese.MatchString(text)
}

func addLocalScopeReview(s Snapshot, f Finding, input map[string]interface{}) {
	if local, ok := localScopeForCandidate(s, f); ok {
		input["host_local_variable_declaration"] = local
	}
}
