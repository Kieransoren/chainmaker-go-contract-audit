package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

const SDKSuccessPathVersion194 = "source-sdk-success-path/1.0"

// A conditional source proof, not a trace produced by executing the contract.
// Each non-error guard is an explicit assumption. SDK error outcomes are free
// variables; no assertion about actual SDK reachability or ledger commit follows.
type SDKSuccessPath194 struct {
	Version             string                `json:"version"`
	ID                  string                `json:"path_id"`
	SourceDigest        string                `json:"source_digest"`
	Function            string                `json:"function"`
	Evidence            Evidence              `json:"function_evidence"`
	Operations          []SDKPathOperation194 `json:"sdk_operations"`
	Guards              []SDKPathGuard194     `json:"continuation_guards"`
	RequiredNilErrors   []string              `json:"success_requires_nil_sdk_errors"`
	UnconstrainedErrors []string              `json:"success_does_not_check_sdk_errors"`
	Success             Evidence              `json:"success_return"`
	Scope               string                `json:"scope"`
}
type SDKPathOperation194 struct {
	ID              string   `json:"operation_id"`
	Method          string   `json:"sdk_method"`
	CallerCall      Evidence `json:"caller_call"`
	SDKCall         Evidence `json:"sdk_call"`
	Helper          string   `json:"helper,omitempty"`
	HelperErrorMode string   `json:"helper_error_mode"`
	ErrorBound      bool     `json:"caller_binds_returned_error"`
}
type SDKPathGuard194 struct {
	Kind        string   `json:"kind"`
	Evidence    Evidence `json:"guard"`
	Required    string   `json:"required_to_continue"`
	OperationID string   `json:"operation_id,omitempty"`
}
type SDKPathUnsupported194 struct {
	Function string   `json:"function"`
	Evidence Evidence `json:"function_evidence"`
	Reason   string   `json:"reason"`
}
type SDKSuccessPathAnalysis194 struct {
	Version      string                  `json:"version"`
	SourceDigest string                  `json:"source_digest"`
	Status       string                  `json:"status"`
	Paths        []SDKSuccessPath194     `json:"paths"`
	Unsupported  []SDKPathUnsupported194 `json:"unsupported_functions"`
}

type sdkPathFunction194 struct {
	factFunction
	receiver string
}
type sdkPathBinding194 struct {
	operation   int
	nilConstant bool
}
type sdkPathBuilder194 struct {
	s         Snapshot
	fn        sdkPathFunction194
	functions []sdkPathFunction194
	units     []*factUnit
	ref       SDKReference
	strings   map[*ast.Object]bool
	errors    map[*ast.Object]sdkPathBinding194
	fact      SDKSuccessPath194
}

func receiverType194(f *ast.FuncDecl) string {
	if f.Recv == nil {
		return ""
	}
	if len(f.Recv.List) != 1 {
		return "?"
	}
	e := f.Recv.List[0].Type
	if p, ok := e.(*ast.StarExpr); ok {
		e = p.X
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return "?"
	}
	return id.Name
}
func samePathPackage194(a, b sdkPathFunction194) bool {
	return path.Dir(a.unit.file.Path) == path.Dir(b.unit.file.Path) && a.unit.tree.Name.Name == b.unit.tree.Name.Name
}
func sdkPathFunctions194(s Snapshot) ([]sdkPathFunction194, []*factUnit, bool) {
	var out []sdkPathFunction194
	var units []*factUnit
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			return nil, nil, false
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		units = append(units, u)
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Body != nil {
				out = append(out, sdkPathFunction194{factFunction{u, f}, receiverType194(f)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.unit.file.Path != b.unit.file.Path {
			return a.unit.file.Path < b.unit.file.Path
		}
		return a.decl.Pos() < b.decl.Pos()
	})
	return out, units, true
}
func (b *sdkPathBuilder194) safePackage() bool {
	declared := map[string]bool{}
	for _, u := range b.units {
		if path.Dir(u.file.Path) != path.Dir(b.fn.unit.file.Path) || u.tree.Name.Name != b.fn.unit.tree.Name.Name {
			continue
		}
		for _, d := range u.tree.Decls {
			names := []string{}
			switch v := d.(type) {
			case *ast.FuncDecl:
				if v.Recv == nil {
					names = append(names, v.Name.Name)
				}
			case *ast.GenDecl:
				for _, sp := range v.Specs {
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						names = append(names, sp.Name.Name)
					case *ast.ValueSpec:
						for _, id := range sp.Names {
							names = append(names, id.Name)
						}
					}
				}
			}
			for _, name := range names {
				if name == "_" {
					continue
				}
				if declared[name] {
					return false
				}
				declared[name] = true
			}
		}
		for _, name := range []string{"nil", "error", "string", "byte"} {
			if u.tree.Scope.Objects[name] != nil {
				return false
			}
		}
		for alias, p := range b.fn.unit.imports {
			if (p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" || p == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo") && u.tree.Scope.Objects[alias] != nil {
				return false
			}
		}
	}
	matches := 0
	for _, f := range b.functions {
		if samePathPackage194(b.fn, f) && f.decl.Name.Name == b.fn.decl.Name.Name && f.receiver == b.fn.receiver {
			matches++
		}
	}
	if b.fn.receiver != "" {
		types := 0
		for _, u := range b.units {
			if path.Dir(u.file.Path) != path.Dir(b.fn.unit.file.Path) || u.tree.Name.Name != b.fn.unit.tree.Name.Name {
				continue
			}
			for _, d := range u.tree.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok || g.Tok != token.TYPE {
					continue
				}
				for _, sp := range g.Specs {
					t := sp.(*ast.TypeSpec)
					if t.Name.Name == b.fn.receiver {
						_, ok := t.Type.(*ast.StructType)
						if !ok || t.Assign.IsValid() {
							return false
						}
						types++
					}
				}
			}
		}
		if types != 1 {
			return false
		}
	}
	return b.fn.receiver != "?" && matches == 1
}
func stringParameters194(f *ast.FuncDecl, env map[*ast.Object]bool) bool {
	if f.Type.TypeParams != nil || f.Type.Params == nil {
		return false
	}
	for _, p := range f.Type.Params.List {
		id, ok := p.Type.(*ast.Ident)
		if !ok || id.Name != "string" || id.Obj != nil || len(p.Names) == 0 {
			return false
		}
		for _, n := range p.Names {
			if n.Obj == nil || n.Name == "_" {
				return false
			}
			env[n.Obj] = true
		}
	}
	return len(env) <= 8
}
func (b *sdkPathBuilder194) pure(e ast.Expr, env map[*ast.Object]bool, budget *int) bool {
	*budget--
	if *budget < 0 {
		return false
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Obj != nil && env[x.Obj] && x.Name != "_"
	case *ast.BasicLit:
		_, err := strconv.Unquote(x.Value)
		return x.Kind == token.STRING && err == nil && len(x.Value) <= 4096
	case *ast.ParenExpr:
		return b.pure(x.X, env, budget)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && b.pure(x.X, env, budget) && b.pure(x.Y, env, budget)
	}
	return false
}
func (b *sdkPathBuilder194) arguments(call *ast.CallExpr, env map[*ast.Object]bool) bool {
	if call.Ellipsis.IsValid() {
		return false
	}
	for _, arg := range call.Args {
		budget := 64
		if !b.pure(arg, env, &budget) {
			return false
		}
	}
	return true
}
func sdkPathMethod194(call *ast.CallExpr, u *factUnit, ref SDKReference) (string, int) {
	n := sdkCallName(call, u.imports)
	if ref.Methods[n] == "" || call.Ellipsis.IsValid() {
		return "", 0
	}
	switch n {
	case "PutState":
		if len(call.Args) == 3 {
			return n, 1
		}
	case "PutStateFromKey":
		if len(call.Args) == 2 {
			return n, 1
		}
	case "GetState":
		if len(call.Args) == 2 {
			return n, 2
		}
	case "GetStateFromKey":
		if len(call.Args) == 1 {
			return n, 2
		}
	}
	return "", 0
}
func (b *sdkPathBuilder194) helper(call *ast.CallExpr) (sdkPathFunction194, bool) {
	name, receiver := "", ""
	switch x := call.Fun.(type) {
	case *ast.Ident:
		if x.Obj != nil && x.Obj.Kind != ast.Fun {
			return sdkPathFunction194{}, false
		}
		name = x.Name
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		r := b.fn.decl.Recv
		if !ok || r == nil || len(r.List) != 1 || len(r.List[0].Names) != 1 || id.Obj != r.List[0].Names[0].Obj {
			return sdkPathFunction194{}, false
		}
		name, receiver = x.Sel.Name, b.fn.receiver
	default:
		return sdkPathFunction194{}, false
	}
	var matches []sdkPathFunction194
	for _, f := range b.functions {
		if samePathPackage194(b.fn, f) && f.decl.Name.Name == name && f.receiver == receiver {
			matches = append(matches, f)
		}
	}
	if len(matches) != 1 || matches[0].decl == b.fn.decl {
		return sdkPathFunction194{}, false
	}
	return matches[0], true
}
func helperErrorSignature194(f sdkPathFunction194, arity int) bool {
	r := f.decl.Type.Results
	if r == nil || len(r.List) != arity {
		return false
	}
	for i, field := range r.List {
		id, ok := field.Type.(*ast.Ident)
		want := "error"
		if arity == 2 && i == 0 {
			want = "string"
		}
		if !ok || len(field.Names) != 0 || id.Name != want || id.Obj != nil {
			return false
		}
	}
	return true
}
func nilExpression194(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil" && id.Obj == nil
}
func (b *sdkPathBuilder194) localObject(id *ast.Ident) bool {
	return id.Obj != nil && id.Obj.Pos() > b.fn.decl.Pos() && id.Obj.Pos() < b.fn.decl.End()
}

// Only a direct SDK call or a one-level transparent/discarding helper is used.
// Argument purity and result signatures are checked independently at both sites.
func (b *sdkPathBuilder194) operation(call *ast.CallExpr) (SDKPathOperation194, int, bool) {
	bad := SDKPathOperation194{}
	if !b.arguments(call, b.strings) {
		return bad, 0, false
	}
	n, arity := sdkPathMethod194(call, b.fn.unit, b.ref)
	op := SDKPathOperation194{Method: n, CallerCall: b.fn.unit.evidence(call), SDKCall: b.fn.unit.evidence(call), HelperErrorMode: "DIRECT_SDK_ERROR"}
	if n != "" {
		return op, arity, true
	}
	h, ok := b.helper(call)
	if !ok || len(h.decl.Body.List) > 2 {
		return bad, 0, false
	}
	env := map[*ast.Object]bool{}
	if !stringParameters194(h.decl, env) || len(env) != len(call.Args) {
		return bad, 0, false
	}
	for alias, p := range h.unit.imports {
		if p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			for _, u := range b.units {
				if path.Dir(u.file.Path) == path.Dir(h.unit.file.Path) && u.tree.Name.Name == h.unit.tree.Name.Name && u.tree.Scope.Objects[alias] != nil {
					return bad, 0, false
				}
			}
		}
	}
	var direct *ast.CallExpr
	mode := "FORWARDS_SDK_ERROR"
	if len(h.decl.Body.List) == 1 {
		ret, yes := h.decl.Body.List[0].(*ast.ReturnStmt)
		if !yes || len(ret.Results) != 1 {
			return bad, 0, false
		}
		direct, ok = ret.Results[0].(*ast.CallExpr)
		if !ok {
			return bad, 0, false
		}
	} else {
		assign, yes := h.decl.Body.List[0].(*ast.AssignStmt)
		ret, ry := h.decl.Body.List[1].(*ast.ReturnStmt)
		if !yes || !ry || len(assign.Rhs) != 1 || len(assign.Lhs) < 1 || len(assign.Lhs) > 2 {
			return bad, 0, false
		}
		direct, ok = assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return bad, 0, false
		}
		last, yes := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
		if !yes || last.Name != "_" || len(ret.Results) != len(assign.Lhs) || !nilExpression194(ret.Results[len(ret.Results)-1]) {
			return bad, 0, false
		}
		if len(assign.Lhs) == 2 {
			v, yes := assign.Lhs[0].(*ast.Ident)
			if !yes || v.Name == "_" || !boundID(ret.Results[0], v) || assign.Tok != token.DEFINE {
				return bad, 0, false
			}
		} else if assign.Tok != token.ASSIGN {
			return bad, 0, false
		}
		mode = "DISCARDS_SDK_ERROR_RETURNS_NIL"
	}
	n, arity = sdkPathMethod194(direct, h.unit, b.ref)
	if n == "" || !helperErrorSignature194(h, arity) || !b.arguments(direct, env) {
		return bad, 0, false
	}
	if len(h.decl.Body.List) == 2 {
		a := h.decl.Body.List[0].(*ast.AssignStmt)
		if len(a.Lhs) != arity {
			return bad, 0, false
		}
	}
	op.Method, op.SDKCall, op.Helper, op.HelperErrorMode = n, h.unit.evidence(direct), h.decl.Name.Name, mode
	return op, arity, true
}
func (b *sdkPathBuilder194) assignment(a *ast.AssignStmt) bool {
	if len(a.Rhs) != 1 || len(a.Lhs) == 0 || a.Tok != token.DEFINE && a.Tok != token.ASSIGN {
		return false
	}
	if call, ok := a.Rhs[0].(*ast.CallExpr); ok {
		op, arity, yes := b.operation(call)
		if !yes || len(a.Lhs) != arity || len(b.fact.Operations) >= 4 {
			return false
		}
		for i, expr := range a.Lhs {
			id, ok := expr.(*ast.Ident)
			if !ok || id.Name != "_" && !b.localObject(id) {
				return false
			}
			if id.Name != "_" {
				_, wasError := b.errors[id.Obj]
				if i < arity-1 && wasError || i == arity-1 && b.strings[id.Obj] {
					return false
				}
			}
			if i < arity-1 && id.Name != "_" {
				b.strings[id.Obj] = true
				delete(b.errors, id.Obj)
			}
		}
		id := a.Lhs[arity-1].(*ast.Ident)
		op.ErrorBound = id.Name != "_"
		op.ID = fmt.Sprintf("sdk_%d", len(b.fact.Operations)+1)
		b.fact.Operations = append(b.fact.Operations, op)
		if op.ErrorBound {
			b.errors[id.Obj] = sdkPathBinding194{len(b.fact.Operations) - 1, op.HelperErrorMode == "DISCARDS_SDK_ERROR_RETURNS_NIL"}
			delete(b.strings, id.Obj)
		}
		return true
	}
	if len(a.Lhs) != 1 {
		return false
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	budget := 64
	if !ok || id.Obj == nil || id.Name == "_" || !b.pure(a.Rhs[0], b.strings, &budget) {
		return false
	}
	if _, wasError := b.errors[id.Obj]; wasError {
		return false
	}
	// Package assignments are not supported, even if the RHS is pure.
	local := false
	ast.Inspect(b.fn.decl, func(n ast.Node) bool {
		if n == id.Obj.Decl {
			local = true
		}
		return true
	})
	if !local && !b.strings[id.Obj] {
		return false
	}
	b.strings[id.Obj] = true
	delete(b.errors, id.Obj)
	return true
}
func (b *sdkPathBuilder194) errorReturn(body *ast.BlockStmt) bool {
	if len(body.List) != 1 {
		return false
	}
	ret, ok := body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !staticSDKCall(call, b.fn.unit, "Error") || len(call.Args) != 1 {
		return false
	}
	budget := 64
	if b.pure(call.Args[0], b.strings, &budget) {
		return true
	}
	c, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(c.Args) != 0 || c.Ellipsis.IsValid() {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Error" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	_, ok = b.errors[id.Obj]
	return ok
}
func (b *sdkPathBuilder194) guard(g *ast.IfStmt) bool {
	if g.Else != nil {
		return false
	}
	if g.Init != nil {
		a, ok := g.Init.(*ast.AssignStmt)
		if !ok || !b.assignment(a) {
			return false
		}
	}
	if !b.errorReturn(g.Body) {
		return false
	}
	c, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || c.Op != token.NEQ && c.Op != token.EQL {
		return false
	}
	id, ok := c.X.(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	guard := SDKPathGuard194{Evidence: b.fn.unit.evidence(g)}
	if nilExpression194(c.Y) {
		binding, ok := b.errors[id.Obj]
		if !ok || c.Op != token.NEQ {
			return false
		}
		guard.OperationID = b.fact.Operations[binding.operation].ID
		if binding.nilConstant {
			guard.Kind = "HELPER_RETURNS_NIL_GUARD_ALWAYS_FALSE"
			guard.Required = "helper returned nil; this guard does not inspect its SDK error"
		} else {
			op := b.fact.Operations[binding.operation]
			guard.Kind = "SDK_ERROR_MUST_BE_NIL"
			guard.OperationID = op.ID
			guard.Required = op.ID + ".error == nil"
			b.fact.RequiredNilErrors = append(b.fact.RequiredNilErrors, op.ID)
		}
	} else {
		lit, ok := literalString(c.Y)
		if !ok || lit != "" || !b.strings[id.Obj] {
			return false
		}
		guard.Kind = "OTHER_GUARD_ASSUMED_FALSE"
		guard.Required = "!(" + b.fn.unit.evidence(g.Cond).Quote + ")"
	}
	b.fact.Guards = append(b.fact.Guards, guard)
	return true
}
func (b *sdkPathBuilder194) build() bool {
	if !b.safePackage() || !stringParameters194(b.fn.decl, b.strings) || len(b.fn.decl.Body.List) < 2 || len(b.fn.decl.Body.List) > 64 {
		return false
	}
	stmts := b.fn.decl.Body.List
	for _, stmt := range stmts[:len(stmts)-1] {
		switch x := stmt.(type) {
		case *ast.AssignStmt:
			if !b.assignment(x) {
				return false
			}
		case *ast.IfStmt:
			if !b.guard(x) {
				return false
			}
		case *ast.ExprStmt:
			call, ok := x.X.(*ast.CallExpr)
			if !ok {
				return false
			}
			op, _, ok := b.operation(call)
			if !ok || len(b.fact.Operations) >= 4 {
				return false
			}
			op.ID = fmt.Sprintf("sdk_%d", len(b.fact.Operations)+1)
			b.fact.Operations = append(b.fact.Operations, op)
		default:
			return false
		}
	}
	ret, ok := stmts[len(stmts)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || len(b.fact.Operations) == 0 {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !staticSDKCall(call, b.fn.unit, "Success") || len(call.Args) != 1 {
		return false
	}
	conv, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 || conv.Ellipsis.IsValid() {
		return false
	}
	arr, ok := conv.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	id, ok := arr.Elt.(*ast.Ident)
	if !ok || id.Name != "byte" || id.Obj != nil {
		return false
	}
	budget := 64
	if !b.pure(conv.Args[0], b.strings, &budget) {
		return false
	}
	b.fact.Success = b.fn.unit.evidence(ret)
	seen := map[string]bool{}
	for _, id := range b.fact.RequiredNilErrors {
		seen[id] = true
	}
	for _, op := range b.fact.Operations {
		if !seen[op.ID] {
			b.fact.UnconstrainedErrors = append(b.fact.UnconstrainedErrors, op.ID)
		}
	}
	return true
}

// SourceSDKSuccessPaths194 never imports, compiles or executes uploaded code.
// Missing/unsupported paths remain explicit and must never be interpreted safe.
func SourceSDKSuccessPaths194(s Snapshot) SDKSuccessPathAnalysis194 {
	out := SDKSuccessPathAnalysis194{Version: SDKSuccessPathVersion194, SourceDigest: s.Digest, Status: "BOUNDED_SOURCE_ANALYSIS_ONLY", Paths: []SDKSuccessPath194{}, Unsupported: []SDKPathUnsupported194{}}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		out.Status = "UNSUPPORTED_SDK"
		return out
	}
	functions, units, ok := sdkPathFunctions194(s)
	if !ok {
		out.Status = "UNSUPPORTED_PARSE"
		return out
	}
	if len(functions) > 128 {
		out.Status = "UNSUPPORTED_BUDGET"
		return out
	}
	for _, fn := range functions {
		if !declaredSDKResponse(fn.factFunction) {
			continue
		}
		name := fn.decl.Name.Name
		if fn.receiver != "" {
			name = fn.receiver + "." + name
		}
		b := sdkPathBuilder194{s: s, fn: fn, functions: functions, units: units, ref: ref, strings: map[*ast.Object]bool{}, errors: map[*ast.Object]sdkPathBinding194{}, fact: SDKSuccessPath194{Version: SDKSuccessPathVersion194, SourceDigest: s.Digest, Function: name, Evidence: fn.unit.evidence(fn.decl), Operations: []SDKPathOperation194{}, Guards: []SDKPathGuard194{}, RequiredNilErrors: []string{}, UnconstrainedErrors: []string{}, Scope: "Conditional, sequential, bounded source path to the shown Success. All OTHER_GUARD_ASSUMED_FALSE requirements and call/return assumptions must hold. SDK error variables are symbolic assumptions, not observed outcomes. A helper forwarding an error is distinct from a caller rejecting it; an overwritten binding loses the previous error. No arbitrary source execution, runtime reachability, read-value-on-error guarantee, ledger mutation/commit/rollback, concurrency or whole-contract safety proof."}}
		if !b.build() {
			out.Unsupported = append(out.Unsupported, SDKPathUnsupported194{name, fn.unit.evidence(fn.decl), "Outside bounded linear SDK/string/error-guard language; no success-path proof"})
			continue
		}
		b.fact.ID = "sp_" + Hash([]byte(SDKSuccessPathVersion194 + "\x00" + s.Digest + "\x00" + string(JSON(b.fact))))[:32]
		out.Paths = append(out.Paths, b.fact)
	}
	return out
}

const sdkSuccessPathObligations194 = `SDK SUCCESS PATHS are conditional read-only source facts, NOT executed traces or eligible claims.fact_id. All success_requires_nil_sdk_errors and OTHER_GUARD_ASSUMED_FALSE requirements are conjunctive. An earlier SDK failure may reach a later call without reaching Success: a checked later read/write failure still rejects. A forwarded Go error is checked by the caller, not inside the transparent helper. A helper returning nil after discarding an SDK error makes the caller's error guard ineffective for that SDK error; a nonempty returned read value may still trigger duplicate rejection. Read values and SDK errors are separate assumptions; do not infer an error always yields an empty value. Local operation IDs belong only to their source-bound path_id. Unsupported functions are unproved. Preserve this scope and the original explanation; these facts do not validate arbitrary advice, runtime reachability, ledger changes/rollback or a patch.`

// Full source remains in files. The report retains exact quotes; model context
// references byte spans to avoid adding a second copy of each function body.
func sdkSuccessPathInput194(a SDKSuccessPathAnalysis194) map[string]interface{} {
	paths := []map[string]interface{}{}
	for _, p := range a.Paths {
		ops := []map[string]interface{}{}
		guards := []map[string]interface{}{}
		for _, op := range p.Operations {
			ops = append(ops, map[string]interface{}{"operation_id": op.ID, "sdk_method": op.Method, "caller_call": evidenceInput187(op.CallerCall, false), "sdk_call": evidenceInput187(op.SDKCall, false), "helper": op.Helper, "helper_error_mode": op.HelperErrorMode, "caller_binds_returned_error": op.ErrorBound})
		}
		for _, g := range p.Guards {
			guards = append(guards, map[string]interface{}{"kind": g.Kind, "guard": evidenceInput187(g.Evidence, false), "required_to_continue": g.Required, "operation_id": g.OperationID})
		}
		paths = append(paths, map[string]interface{}{"path_id": p.ID, "function": p.Function, "function_evidence": evidenceInput187(p.Evidence, false), "sdk_operations": ops, "continuation_guards": guards, "success_requires_nil_sdk_errors": p.RequiredNilErrors, "success_does_not_check_sdk_errors": p.UnconstrainedErrors, "success_return": evidenceInput187(p.Success, false), "scope": p.Scope})
	}
	unknown := []map[string]interface{}{}
	for _, u := range a.Unsupported {
		unknown = append(unknown, map[string]interface{}{"function": u.Function, "function_evidence": evidenceInput187(u.Evidence, false), "reason": u.Reason})
	}
	return map[string]interface{}{"version": a.Version, "source_digest": a.SourceDigest, "status": a.Status, "paths": paths, "unsupported_functions": unknown}
}
