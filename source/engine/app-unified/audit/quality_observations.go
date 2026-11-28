package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

type SourceObservation struct {
	Code     string `json:"code"`
	File     string `json:"file"`
	Function string `json:"function"`
	Start    int    `json:"start_byte"`
	End      int    `json:"end_byte"`
	Detail   string `json:"detail"`
}

// Narrow source-order facts, not execution results or vulnerability labels.
func sourceObservations(s Snapshot) []SourceObservation {
	out := []SourceObservation{}
	helpers := stateWriteHelperNames(s)
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			continue
		}
		imports := map[string]string{}
		for _, im := range tree.Imports {
			p := strings.Trim(im.Path.Value, "\"")
			name := p[strings.LastIndex(p, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			imports[name] = p
		}
		for _, decl := range tree.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok || f.Body == nil {
				continue
			}
			add := func(code, detail string) {
				out = append(out, SourceObservation{code, file.Path, f.Name.Name, fs.Position(f.Pos()).Offset, fs.Position(f.End()).Offset, detail})
			}
			if overwritesPackageMapSlot(f, tree, imports) {
				add("CURRENT_ARGUMENT_OVERWRITES_MAP_SLOT_BEFORE_RETURN", "The two-statement sequential path replaces this package map slot with the current argument before returning it. Prior sequential calls do not establish influence on this payload. Concurrency, aliases and external mutation are not proven or modeled. Missing durable storage is a separate concern.")
			}
			guard := s.Policy.Protected[f.Name.Name]
			if guard == "" {
				continue
			}
			writeAt, guardAt := -1, -1
			for i, stmt := range f.Body.List {
				ast.Inspect(stmt, func(n ast.Node) bool {
					if _, ok := n.(*ast.FuncLit); ok {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if id, ok := call.Fun.(*ast.Ident); ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
						if id.Name == guard && guardAt < 0 {
							guardAt = i
						}
						if helpers[id.Name] && writeAt < 0 {
							writeAt = i
						}
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						if inst, ok := sel.X.(*ast.SelectorExpr); ok && inst.Sel.Name == "Instance" {
							if pkg, ok := inst.X.(*ast.Ident); ok && imports[pkg.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" && (strings.HasPrefix(sel.Sel.Name, "PutState") || strings.HasPrefix(sel.Sel.Name, "DelState")) && writeAt < 0 {
								writeAt = i
							}
						}
					}
					return true
				})
			}
			if writeAt >= 0 && guardAt > writeAt {
				add("STATE_API_SYNTACTICALLY_BEFORE_DECLARED_GUARD", "A potential state API/helper invocation appears in an earlier top-level statement than the declared guard. This is source order only; transaction success, committed state and chain rollback were not executed or verified.")
			}
		}
	}
	return out
}

func overwritesPackageMapSlot(f *ast.FuncDecl, tree *ast.File, imports map[string]string) bool {
	if len(f.Body.List) != 2 {
		return false
	}
	a, ok := f.Body.List[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return false
	}
	lhs, ok := a.Lhs[0].(*ast.IndexExpr)
	if !ok {
		return false
	}
	name, ok := lhs.X.(*ast.Ident)
	if !ok || name.Obj == nil || tree.Scope.Objects[name.Name] != name.Obj {
		return false
	}
	key, ok := lhs.Index.(*ast.BasicLit)
	if !ok || key.Kind != token.STRING {
		return false
	}
	text, e := strconv.Unquote(key.Value)
	if e != nil {
		return false
	}
	arg, ok := a.Rhs[0].(*ast.Ident)
	if !ok || arg.Obj == nil {
		return false
	}
	parameter := false
	for _, p := range f.Type.Params.List {
		for _, id := range p.Names {
			if id.Obj == arg.Obj {
				parameter = true
			}
		}
	}
	if !parameter {
		return false
	}
	r, ok := f.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return false
	}
	success, ok := r.Results[0].(*ast.CallExpr)
	if !ok || len(success.Args) != 1 {
		return false
	}
	sel, ok := success.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Success" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
		return false
	}
	conv, ok := success.Args[0].(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 {
		return false
	}
	arr, ok := conv.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	elt, ok := arr.Elt.(*ast.Ident)
	if !ok || elt.Name != "byte" {
		return false
	}
	read, ok := conv.Args[0].(*ast.IndexExpr)
	if !ok {
		return false
	}
	readName, ok := read.X.(*ast.Ident)
	if !ok || readName.Obj != name.Obj {
		return false
	}
	readKey, ok := read.Index.(*ast.BasicLit)
	if !ok || readKey.Kind != token.STRING {
		return false
	}
	other, e := strconv.Unquote(readKey.Value)
	return e == nil && other == text
}

func contradictoryProse(s Snapshot, f Finding) []string {
	checks := []string{}
	text := f.Reason + "\n" + f.Preconditions
	for _, o := range sourceObservations(s) {
		if o.File != f.Evidence.File || o.Start >= f.Evidence.End || f.Evidence.Start >= o.End {
			continue
		}
		if o.Code == "CURRENT_ARGUMENT_OVERWRITES_MAP_SLOT_BEFORE_RETURN" {
			claim := strings.Contains(text, "先前调用影响") || strings.Contains(text, "先前调用的影响") || strings.Contains(text, "受先前") || strings.Contains(text, "受此前") || strings.Contains(text, "前一次调用影响")
			qualified := strings.Contains(text, "不能证明") || strings.Contains(text, "未证明") || strings.Contains(text, "未证实") || strings.Contains(text, "不受") || strings.Contains(text, "不依赖")
			if claim && !qualified {
				checks = append(checks, "PRIOR_CALL_INFLUENCE_NOT_SOURCE_SUPPORTED")
			}
		}
		if o.Code == "STATE_API_SYNTACTICALLY_BEFORE_DECLARED_GUARD" {
			claim := strings.Contains(text, "完成账本写入") || strings.Contains(text, "写入已发生") || strings.Contains(text, "已把数据写入账本") || strings.Contains(text, "已提交")
			qualified := (strings.Contains(text, "提交") || strings.Contains(text, "回滚")) && (strings.Contains(text, "未知") || strings.Contains(text, "不能证明") || strings.Contains(text, "未验证") || strings.Contains(text, "待核验"))
			if claim && !qualified {
				checks = append(checks, "COMMITTED_STATE_NOT_OBSERVED")
			}
		}
	}
	return checks
}
