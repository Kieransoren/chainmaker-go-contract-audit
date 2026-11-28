package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
)

type ReplayHelperSDKCall struct {
	Method         string   `json:"sdk_method"`
	Evidence       Evidence `json:"evidence"`
	ErrorDiscarded bool     `json:"error_explicitly_discarded"`
}

type ReplayHelperInspection struct {
	Version          string                `json:"version"`
	Caller           string                `json:"caller_function"`
	HelperName       string                `json:"helper_function"`
	Call             Evidence              `json:"call"`
	Helper           Evidence              `json:"helper"`
	SDKCalls         []ReplayHelperSDKCall `json:"direct_sdk_syntax"`
	Scope            string                `json:"scope"`
	TailRead         *Evidence             `json:"direct_tail_read_return,omitempty"`
	CallerErrorGuard *Evidence             `json:"caller_immediate_error_rejection,omitempty"`
	LeadingWrite     *Evidence             `json:"leading_discarded_write_before_tail_read,omitempty"`
}

// Syntactic observations for direct, uniquely named free callees in the same
// Go directory. Never follows closures, methods, function values or recursion;
// never changes the conservative replay proof or executes source.
func inspectReplayHelpers(s Snapshot) []ReplayHelperInspection {
	out := []ReplayHelperInspection{}
	if len(s.Policy.Replays) == 0 || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return out
	}
	functions := map[string][]factFunction{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			continue
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Body != nil {
				functions[f.Name.Name] = append(functions[f.Name.Name], factFunction{u, f})
			}
		}
	}
	names := []string{}
	for n := range s.Policy.Replays {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		owners := functions[name]
		if len(owners) != 1 {
			continue
		}
		owner := owners[0]
		ast.Inspect(owner.decl.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			c, ok := n.(*ast.CallExpr)
			if !ok || len(out) >= 16 {
				return true
			}
			id, ok := c.Fun.(*ast.Ident)
			if !ok || id.Name == name || (id.Obj != nil && id.Obj.Kind != ast.Fun) {
				return true
			}
			fs := functions[id.Name]
			if len(fs) != 1 {
				return true
			}
			f := fs[0]
			if f.decl.Recv != nil || len(f.decl.Body.List) == 0 || len(f.decl.Body.List) > 64 || filepath.Dir(f.unit.file.Path) != filepath.Dir(owner.unit.file.Path) || f.unit.tree.Name.Name != owner.unit.tree.Name.Name {
				return true
			}
			discarded := map[*ast.CallExpr]bool{}
			ast.Inspect(f.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				a, ok := n.(*ast.AssignStmt)
				if !ok || len(a.Rhs) != 1 {
					return true
				}
				call, ok := a.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				method := sdkCallName(call, f.unit.imports)
				index := -1
				if method == "GetState" && len(a.Lhs) == 2 {
					index = 1
				}
				if method == "PutState" && len(a.Lhs) == 1 {
					index = 0
				}
				if index >= 0 {
					if id, ok := a.Lhs[index].(*ast.Ident); ok && id.Name == "_" {
						discarded[call] = true
					}
				}
				return true
			})
			calls := []ReplayHelperSDKCall{}
			ast.Inspect(f.decl.Body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				method := sdkCallName(call, f.unit.imports)
				if method != "" && len(calls) < 16 {
					calls = append(calls, ReplayHelperSDKCall{method, f.unit.evidence(call), discarded[call]})
				}
				return true
			})
			inspection := ReplayHelperInspection{Version: "replay-helper-syntax/1.1", Caller: name, HelperName: id.Name, Call: owner.unit.evidence(c), Helper: f.unit.evidence(f.decl), SDKCalls: calls, Scope: "Direct syntax only: calls can be conditional/unreachable; missing calls do not establish purity. No transitive analysis, source execution, chain commit/rollback or business proof."}
			last := f.decl.Body.List[len(f.decl.Body.List)-1]
			if ret, ok := last.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
				if read, ok := ret.Results[0].(*ast.CallExpr); ok && sdkCallName(read, f.unit.imports) == "GetState" {
					e := f.unit.evidence(read)
					inspection.TailRead = &e
				}
			}
			for i, stmt := range owner.decl.Body.List {
				if a, ok := stmt.(*ast.AssignStmt); ok && len(a.Rhs) == 1 && a.Rhs[0] == c && len(a.Lhs) == 2 && i+1 < len(owner.decl.Body.List) {
					if er, ok := a.Lhs[1].(*ast.Ident); ok && er.Name != "_" && errorReject(owner.decl.Body.List[i+1], er, owner.unit.imports) {
						e := owner.unit.evidence(owner.decl.Body.List[i+1])
						inspection.CallerErrorGuard = &e
					}
				}
			}
			if inspection.TailRead != nil && len(f.decl.Body.List) == 2 {
				if a, ok := f.decl.Body.List[0].(*ast.AssignStmt); ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 {
					if call, ok := a.Rhs[0].(*ast.CallExpr); ok && sdkCallName(call, f.unit.imports) == "PutState" && discarded[call] {
						e := f.unit.evidence(call)
						inspection.LeadingWrite = &e
					}
				}
			}
			out = append(out, inspection)
			return true
		})
	}
	return out
}
