package audit

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

// LocalConstantBinding documents the selected immutable value in the submitted
// module. It does not assert that a dispatcher is reachable at runtime.
type LocalConstantBinding struct {
	ID          string   `json:"id"`
	ImportPath  string   `json:"import_path"`
	Name        string   `json:"name"`
	Value       string   `json:"value"`
	Kind        string   `json:"kind"`
	Import      Evidence `json:"import_evidence"`
	Use         Evidence `json:"use_evidence"`
	Declaration Evidence `json:"declaration_evidence"`
}

type constantDeclaration struct {
	value    string
	evidence Evidence
}

type packageSyntax struct {
	moduleImports map[string]string
	name   string
	files  []parsed
	values map[string]constantDeclaration
	valid  bool
	inert  bool
}

func moduleName(files []File) string {
	if hasGoWorkspace(files) {
		return ""
	}
	for _, file := range files {
		if file.Path != "go.mod" {
			continue
		}
		lines := strings.Split(string(file.Data), "\n")
		for i, line := range lines {
			fields := strings.Fields(strings.SplitN(line, "//", 2)[0])
			if len(fields) == 0 {
				continue
			}
			// A top-level initial module declaration, as emitted by go mod.
			if len(fields) != 2 || fields[0] != "module" {
				return ""
			}
			name := fields[1]
			if quoted, err := strconv.Unquote(name); err == nil {
				name = quoted
			}
			if name == "." || !SafeRelative(name) || strings.ContainsAny(name, "\"'${} \t") {
				return ""
			}
			// A separately declared submodule can own the same import.
			for _, rest := range lines[i+1:] {
				for _, field := range strings.Fields(strings.SplitN(rest, "//", 2)[0]) {
					field = strings.Trim(field, "\"")
					if field == name || strings.HasPrefix(field, name+"/") {
						return ""
					}
				}
			}
			return name
		}
	}
	return ""
}

func unconditionalGoFile(file File, headerEnd int) bool {
	stem := strings.TrimSuffix(path.Base(file.Path), ".go")
	suffix := stem[strings.LastIndex(stem, "_")+1:]
	const platforms = " aix android darwin dragonfly freebsd hurd illumos ios js linux netbsd openbsd plan9 solaris wasip1 windows " +
		"386 amd64 amd64p32 arm arm64 arm64be armbe loong64 mips mips64 mips64le mips64p32 mips64p32le mipsle ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm "
	if strings.Contains(stem, "_") && strings.Contains(platforms, " "+suffix+" ") {
		return false
	}
	for _, line := range strings.Split(string(file.Data[:headerEnd]), "\n") {
		line = strings.TrimSpace(line)
		if constraint.IsGoBuild(line) || constraint.IsPlusBuild(line) {
			return false
		}
	}
	return true
}

func parsePackageSyntax(files []File) packageSyntax {
	result := packageSyntax{valid: true, inert: true, values: map[string]constantDeclaration{}}
	names := map[string]int{}
	for _, file := range files {
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.DeclarationErrors|parser.ParseComments)
		if err != nil || (result.name != "" && result.name != tree.Name.Name) {
			result.valid, result.inert = false, false
			continue
		}
		result.name = tree.Name.Name
		p := parsed{f: file, tree: tree, set: fs}
		result.files = append(result.files, p)
		stable := unconditionalGoFile(file, fs.Position(tree.Package).Offset)
		for _, im := range tree.Imports {
			stable = stable && im.Path.Value != "\"C\""
		}
		if len(tree.Imports) != 0 || !stable {
			result.inert = false
		}
		for name := range tree.Scope.Objects {
			names[name]++
		}
		for _, d := range tree.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				result.inert = false
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				if len(v.Names) != len(v.Values) || v.Type != nil {
					result.inert = false
					continue
				}
				for i, expr := range v.Values {
					text := detectionString(expr, nil)
					if !stable || !text.known {
						result.inert = false
						continue
					}
					if name := v.Names[i].Name; ast.IsExported(name) {
						result.values[name] = constantDeclaration{text.value, detectionEvidence(p, v)}
					}
				}
			}
		}
	}
	for name, count := range names {
		if count != 1 {
			delete(result.values, name)
			result.inert = false
		}
	}
	return result
}

func entryCaseSelectors(p parsed) map[ast.Expr]bool {
	labels := map[ast.Expr]bool{}
	imports := factImports(p.tree)
	for _, d := range p.tree.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "InvokeContract" || receiverType(fn) == "" || fn.Body == nil ||
			len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
			continue
		}
		results := fn.Type.Results
		if results == nil || len(results.List) != 1 || len(results.List[0].Names) > 1 {
			continue
		}
		response, ok := results.List[0].Type.(*ast.SelectorExpr)
		if !ok || response.Sel.Name != "Response" {
			continue
		}
		pkg, ok := response.X.(*ast.Ident)
		if !ok || pkg.Obj != nil || imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo" {
			continue
		}
		typ, ok := fn.Type.Params.List[0].Type.(*ast.Ident)
		if !ok || typ.Name != "string" || typ.Obj != nil {
			continue
		}
		for _, stmt := range fn.Body.List {
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok || sw.Init != nil || !sameID211(sw.Tag, fn.Type.Params.List[0].Names[0]) {
				continue
			}
			for _, arm := range sw.Body.List {
				for _, expr := range arm.(*ast.CaseClause).List {
					labels[expr] = true
				}
			}
		}
	}
	return labels
}

func localImportDirectory(module, name string) (string, bool) {
	if module == "" {
		return "", false
	}
	if name == module {
		return ".", true
	}
	prefix := module + "/"
	if strings.HasPrefix(name, prefix) {
		return strings.TrimPrefix(name, prefix), true
	}
	return "", false
}

func localConstantBindings(module string, from packageSyntax, packages map[string]packageSyntax) ([]LocalConstantBinding, []string) {
	var bindings []LocalConstantBinding
	unresolved := map[string]bool{}
	for _, p := range from.files {
		labels := entryCaseSelectors(p)
		aliases := map[*ast.ImportSpec]string{}
		counts := map[string]int{}
		for _, im := range p.tree.Imports {
			name, _ := strconv.Unquote(im.Path.Value)
			alias := path.Base(name)
			if dir, local := from.sourceImportDirectory(module, name); local {
				alias = packages[dir].name
			}
			if im.Name != nil {
				alias = im.Name.Name
			}
			aliases[im] = alias
			counts[alias]++
		}
		for _, im := range p.tree.Imports {
			name, err := strconv.Unquote(im.Path.Value)
			dir, local := from.sourceImportDirectory(module, name)
			if err != nil || !local {
				continue
			}
			target := packages[dir]
			alias := aliases[im]
			if !from.valid || !target.valid || counts[alias] != 1 || alias == "" || alias == "." || alias == "_" {
				unresolved[dir] = true
				continue
			}
			count := 0
			ast.Inspect(p.tree, func(node ast.Node) bool {
				sel, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Obj != nil || id.Name != alias || p.tree.Scope.Lookup(alias) != nil {
					return true
				}
				count++
				decl, known := target.values[sel.Sel.Name]
				if !known {
					unresolved[dir] = true
					return true
				}
				kind := "STRING_CONSTANT"
				if labels[sel] {
					kind = "ENTRY_SWITCH_CASE"
				}
				binding := LocalConstantBinding{
					ImportPath: name, Name: sel.Sel.Name, Value: decl.value, Kind: kind,
					Import: detectionEvidence(p, im), Use: detectionEvidence(p, sel), Declaration: decl.evidence,
				}
				binding.ID = "lc_" + Hash(JSON(binding))[:32]
				bindings = append(bindings, binding)
				return true
			})
			if count == 0 || !target.inert {
				unresolved[dir] = true
			}
		}
	}
	var pending []string
	for dir := range unresolved {
		pending = append(pending, dir)
	}
	sort.Strings(pending)
	return bindings, pending
}
