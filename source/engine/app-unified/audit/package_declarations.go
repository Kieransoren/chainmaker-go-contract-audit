package audit

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"path"
	"sort"
	"strconv"
	"strings"
)

// LocalDataBinding ties a data-only type reference to its declaration in the
// submitted module. Import initialization is checked separately.
type LocalDataBinding struct {
	ImportPath  string   `json:"import_path"`
	Name        string   `json:"name"`
	Use         Evidence `json:"use_evidence"`
	Declaration Evidence `json:"declaration_evidence"`
}

type declarationPackage struct {
	pkg   *types.Package
	spans map[string]Evidence
}

type localDeclarationIndex struct {
	module   string
	packages map[string]packageSyntax
	checked  map[string]*declarationPackage
	stdFmt   bool
}

func trustedDeclarationFmt(files []File) bool {
	for _, f := range files {
		if f.Path == "go.mod" {
			for _, part := range strings.Fields(string(f.Data)) {
				if strings.Trim(part, "\"") == "fmt" {
					return false
				}
			}
			return true
		}
	}
	return false
}

func addPackageDataContext(s Snapshot, prompt string, input map[string]interface{}, limit int) (string, map[string]interface{}) {
	if len(s.localDataUses) == 0 {
		return prompt, input
	}
	packet := make(map[string]interface{}, len(input)+1)
	for k, v := range input {
		packet[k] = v
	}
	text := prompt + " local_data_bindings gives exact data-type declarations for these uses. A declaration does not perform a call, read or write. Cite an operation in the audited package to establish a finding."
	packet["local_data_bindings"] = s.localDataUses
	if !packageContextFits(text, packet, limit) {
		return prompt, input
	}
	return text, packet
}

func (x *localDeclarationIndex) Import(name string) (*types.Package, error) {
	if dir, local := localImportDirectory(x.module, name); local {
		if p := x.check(dir); p != nil {
			return p.pkg, nil
		}
		return nil, unsupportedDeclarationImport(name)
	}
	// Declaration checking ignores bodies. A name-only fmt import can
	// provide no value or type to an initializer or declaration.
	if name == "fmt" && x.stdFmt {
		pkg := types.NewPackage(name, name)
		pkg.MarkComplete()
		return pkg, nil
	}
	return nil, unsupportedDeclarationImport(name)
}

type unsupportedDeclarationImport string

func (e unsupportedDeclarationImport) Error() string {
	return "declaration import outside the proof: " + string(e)
}

func (x *localDeclarationIndex) check(dir string) *declarationPackage {
	if result, seen := x.checked[dir]; seen {
		return result
	}
	x.checked[dir] = nil // Reject cycles and failed dependency checks.
	src := x.packages[dir]
	if !src.valid || len(src.files) == 0 || src.name == "main" {
		return nil
	}
	fs := token.NewFileSet()
	var files []*ast.File
	var initializers []ast.Expr
	spans := map[string]Evidence{}
	for _, file := range src.files {
		p := file
		tree, err := parser.ParseFile(fs, p.f.Path, p.f.Data, parser.ParseComments|parser.DeclarationErrors)
		if err != nil || !unconditionalGoFile(p.f, fs.Position(tree.Package).Offset) ||
			strings.Contains(string(p.f.Data), "//go:") || strings.Contains(string(p.f.Data), "/*go:") {
			return nil
		}
		for _, imp := range tree.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			_, local := localImportDirectory(x.module, name)
			if err != nil || (!local && !(name == "fmt" && x.stdFmt)) {
				return nil
			}
		}
		p.tree, p.set = tree, fs
		files = append(files, tree)
		for _, d := range tree.Decls {
			switch decl := d.(type) {
			case *ast.FuncDecl:
				if decl.Name.Name == "init" && decl.Recv == nil {
					return nil
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						spans[s.Name.Name] = detectionEvidence(p, s)
					case *ast.ValueSpec:
						for _, id := range s.Names {
							spans[id.Name] = detectionEvidence(p, s)
						}
						if decl.Tok == token.VAR {
							initializers = append(initializers, s.Values...)
						}
					}
				}
			}
		}
	}
	syntax := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	cfg := types.Config{Importer: x, IgnoreFuncBodies: true, DisableUnusedImportCheck: true,
		Sizes: &types.StdSizes{WordSize: 4, MaxAlign: 4}}
	pkg, err := cfg.Check(path.Join(x.module, dir), fs, files, syntax)
	if err != nil {
		return nil
	}
	for _, e := range initializers {
		if !dataInitializer(e, syntax.Types) {
			return nil
		}
	}
	result := &declarationPackage{pkg, spans}
	x.checked[dir] = result
	return result
}

func dataInitializer(e ast.Expr, values map[ast.Expr]types.TypeAndValue) bool {
	tv := values[e]
	if tv.Value != nil || tv.IsNil() {
		return true
	}
	switch n := e.(type) {
	case *ast.ParenExpr:
		return dataInitializer(n.X, values)
	case *ast.CompositeLit:
		for _, item := range n.Elts {
			if kv, ok := item.(*ast.KeyValueExpr); ok {
				if !dataInitializer(kv.Key, values) || !dataInitializer(kv.Value, values) {
					return false
				}
			} else if !dataInitializer(item, values) {
				return false
			}
		}
		return true
	case *ast.CallExpr:
		// Constant string to []byte is an allocation with no user call.
		t, ok := values[n.Fun].Type.(*types.Slice)
		return ok && values[n.Fun].IsType() && types.Identical(t.Elem(), types.Typ[types.Byte]) &&
			len(n.Args) == 1 && values[n.Args[0]].Value != nil &&
			values[n.Args[0]].Value.Kind() == constant.String
	}
	return false
}

func declarationDataType(t types.Type, visited map[types.Type]bool) bool {
	if visited[t] {
		return true
	}
	visited[t] = true
	if types.NewMethodSet(t).Len() != 0 || types.NewMethodSet(types.NewPointer(t)).Len() != 0 {
		return false
	}
	if named, ok := t.(*types.Named); ok {
		if named.TypeParams().Len() != 0 {
			return false
		}
	}
	switch t := t.Underlying().(type) {
	case *types.Basic:
		return t.Info()&(types.IsString|types.IsBoolean|types.IsInteger) != 0 && t.Kind() != types.Uintptr
	case *types.Pointer:
		return declarationDataType(t.Elem(), visited)
	case *types.Slice:
		return declarationDataType(t.Elem(), visited)
	case *types.Array:
		return declarationDataType(t.Elem(), visited)
	case *types.Struct:
		for i := 0; i < t.NumFields(); i++ {
			field := t.Field(i)
			if field.Embedded() || !declarationDataType(field.Type(), visited) {
				return false
			}
		}
		return true
	}
	return false
}

func (x *localDeclarationIndex) bind(from packageSyntax, previous []LocalConstantBinding, pending []string) (
	[]LocalConstantBinding, []LocalDataBinding, []string,
) {
	if !from.valid || len(pending) == 0 {
		return previous, nil, pending
	}
	unresolved := map[string]bool{}
	probing := map[string]bool{}
	seen := map[string]bool{}
	byUse := map[Evidence]bool{}
	for _, dir := range pending {
		probing[dir] = true
	}
	for _, binding := range previous {
		byUse[binding.Use] = true
	}
	var data []LocalDataBinding
	declared := map[string]bool{}
	for _, p := range from.files {
		for name := range p.tree.Scope.Objects {
			declared[name] = true
		}
	}
	for _, p := range from.files {
		aliases := map[string]string{}
		counts := map[string]int{}
		for _, im := range p.tree.Imports {
			name, _ := strconv.Unquote(im.Path.Value)
			alias := path.Base(name)
			if dir, local := localImportDirectory(x.module, name); local {
				alias = x.packages[dir].name
			}
			if im.Name != nil {
				alias = im.Name.Name
			}
			counts[alias]++
			aliases[name] = alias
		}
		labels := entryCaseSelectors(p)
		for _, im := range p.tree.Imports {
			name, _ := strconv.Unquote(im.Path.Value)
			dir, local := localImportDirectory(x.module, name)
			if !local || !probing[dir] {
				continue
			}
			seen[dir] = true
			target := x.check(dir)
			alias := aliases[name]
			if target == nil || counts[alias] != 1 || alias == "" || alias == "_" || alias == "." || declared[alias] ||
				!unconditionalGoFile(p.f, p.set.Position(p.tree.Package).Offset) {
				unresolved[dir] = true
				continue
			}
			used := false
			ast.Inspect(p.tree, func(node ast.Node) bool {
				sel, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Obj != nil || id.Name != alias || p.tree.Scope.Lookup(alias) != nil {
					return true
				}
				used = true
				obj := target.pkg.Scope().Lookup(sel.Sel.Name)
				span := target.spans[sel.Sel.Name]
				if obj == nil || span.File == "" || !obj.Exported() {
					unresolved[dir] = true
					return true
				}
				use := detectionEvidence(p, sel)
				switch obj := obj.(type) {
				case *types.Const:
					if obj.Val().Kind() != constant.String {
						unresolved[dir] = true
					} else if !byUse[use] {
						kind := "STRING_CONSTANT"
						if labels[sel] {
							kind = "ENTRY_SWITCH_CASE"
						}
						v := LocalConstantBinding{ImportPath: name, Name: obj.Name(), Value: constant.StringVal(obj.Val()),
							Kind: kind, Import: detectionEvidence(p, im), Use: use, Declaration: span}
						v.ID = "lc_" + Hash(JSON(v))[:32]
						previous = append(previous, v)
						byUse[use] = true
					}
				case *types.TypeName:
					if !obj.IsAlias() && declarationDataType(obj.Type(), map[types.Type]bool{}) {
						data = append(data, LocalDataBinding{name, obj.Name(), use, span})
					} else {
						unresolved[dir] = true
					}
				default:
					unresolved[dir] = true
				}
				return true
			})
			if !used {
				unresolved[dir] = true
			}
		}
	}
	for dir := range probing {
		if !seen[dir] {
			unresolved[dir] = true
		}
	}
	residue := make([]string, 0, len(unresolved))
	for dir := range unresolved {
		residue = append(residue, dir)
	}
	sort.Strings(residue)
	return previous, data, residue
}
