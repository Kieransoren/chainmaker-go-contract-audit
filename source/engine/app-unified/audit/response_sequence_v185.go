package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

const ResponseStringSequenceVersion = "source-string-sequences/1.1"

type ResponseStringForwardFact struct {
	Caller        string   `json:"caller"`
	Helper        string   `json:"helper"`
	Parameter     string   `json:"helper_parameter"`
	CallerCall    Evidence `json:"caller_return_call"`
	Argument      Evidence `json:"caller_argument"`
	Write         Evidence `json:"checked_sdk_write"`
	ErrorReturn   Evidence `json:"error_return"`
	SuccessReturn Evidence `json:"success_return"`
	SamePayload   bool     `json:"same_write_and_success_payload"`
}

type responseStringHelper struct {
	fn      factFunction
	param   *ast.Ident
	write   *ast.CallExpr
	guard   *ast.IfStmt
	success *ast.ReturnStmt
}

func responseStringParameter(f *ast.FuncDecl) (*ast.Ident, bool) {
	if f.Recv != nil || f.Type.TypeParams != nil || f.Type.Params == nil || len(f.Type.Params.List) != 1 {
		return nil, false
	}
	p := f.Type.Params.List[0]
	typ, ok := p.Type.(*ast.Ident)
	if !ok || typ.Name != "string" || typ.Obj != nil || len(p.Names) != 1 || p.Names[0].Obj == nil || p.Names[0].Name == "_" {
		return nil, false
	}
	return p.Names[0], true
}

func declaredSDKResponse(fn factFunction) bool {
	r := fn.decl.Type.Results
	if r == nil || len(r.List) != 1 || len(r.List[0].Names) != 0 {
		return false
	}
	t, ok := r.List[0].Type.(*ast.SelectorExpr)
	if !ok || t.Sel.Name != "Response" {
		return false
	}
	p, ok := t.X.(*ast.Ident)
	return ok && p.Obj == nil && fn.unit.imports[p.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
}

func staticSDKCall(c *ast.CallExpr, u *factUnit, name string) bool {
	if c.Ellipsis != token.NoPos {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && u.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
}

// Resolve only a same-package/same-directory plain function. Its SDK call,
// checked error and success payload must all use the one actual string input.
func checkedResponseStringHelper(call *ast.CallExpr, caller factFunction, functions map[string][]factFunction, ref SDKReference) (responseStringHelper, bool) {
	bad := responseStringHelper{}
	if len(call.Args) != 1 || call.Ellipsis != token.NoPos || ref.Methods["PutState"] == "" {
		return bad, false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || len(functions[id.Name]) != 1 {
		return bad, false
	}
	f := functions[id.Name][0]
	if f.unit.tree.Name.Name != caller.unit.tree.Name.Name || path.Dir(f.unit.file.Path) != path.Dir(caller.unit.file.Path) || id.Obj != nil && id.Obj.Decl != f.decl || !declaredSDKResponse(f) || len(f.decl.Body.List) != 2 {
		return bad, false
	}
	param, ok := responseStringParameter(f.decl)
	if !ok {
		return bad, false
	}
	write, ok := checkedCall(f.decl.Body.List[0], f.unit)
	if !ok || sdkCallName(write, f.unit.imports) != "PutState" || len(write.Args) != 3 || write.Ellipsis != token.NoPos {
		return bad, false
	}
	for _, key := range write.Args[:2] {
		lit, ok := key.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return bad, false
		}
		if v, err := strconv.Unquote(lit.Value); err != nil || len(v) > 4096 {
			return bad, false
		}
	}
	value, ok := write.Args[2].(*ast.Ident)
	if !ok || value.Obj != param.Obj {
		return bad, false
	}
	guard := f.decl.Body.List[0].(*ast.IfStmt)
	assign := guard.Init.(*ast.AssignStmt)
	if assign.Tok != token.DEFINE {
		return bad, false
	}
	errID := assign.Lhs[0].(*ast.Ident)
	errorCall := guard.Body.List[0].(*ast.ReturnStmt).Results[0].(*ast.CallExpr)
	if !staticSDKCall(errorCall, f.unit, "Error") || len(errorCall.Args) != 1 {
		return bad, false
	}
	message, ok := errorCall.Args[0].(*ast.CallExpr)
	if !ok || len(message.Args) != 0 || message.Ellipsis != token.NoPos {
		return bad, false
	}
	errorMethod, ok := message.Fun.(*ast.SelectorExpr)
	if !ok || errorMethod.Sel.Name != "Error" {
		return bad, false
	}
	errorObject, ok := errorMethod.X.(*ast.Ident)
	if !ok || errorObject.Obj != errID.Obj {
		return bad, false
	}
	ret, ok := f.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return bad, false
	}
	success, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || !staticSDKCall(success, f.unit, "Success") || len(success.Args) != 1 {
		return bad, false
	}
	conversion, ok := success.Args[0].(*ast.CallExpr)
	if !ok || len(conversion.Args) != 1 || conversion.Ellipsis != token.NoPos {
		return bad, false
	}
	array, ok := conversion.Fun.(*ast.ArrayType)
	if !ok || array.Len != nil {
		return bad, false
	}
	byteType, ok := array.Elt.(*ast.Ident)
	if !ok || byteType.Name != "byte" || byteType.Obj != nil {
		return bad, false
	}
	returned, ok := conversion.Args[0].(*ast.Ident)
	if !ok || returned.Obj != param.Obj {
		return bad, false
	}
	return responseStringHelper{f, param, write, guard, ret}, true
}

// File-local parser objects do not resolve cross-file declarations. Check that
// this closed package scope has no duplicate symbols or builtin/import shadows.
func responseStringScope(s Snapshot, caller, helper factFunction, functions map[string][]factFunction) bool {
	units := map[string]*factUnit{}
	for _, fs := range functions {
		for _, f := range fs {
			units[f.unit.file.Path] = f.unit
		}
	}
	forbidden := map[string]bool{"string": true, "byte": true, "nil": true, "error": true}
	for _, u := range []*factUnit{caller.unit, helper.unit} {
		for alias, module := range u.imports {
			if module == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" || module == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo" {
				forbidden[alias] = true
			}
		}
	}
	names := map[string]bool{}
	declare := func(name string) bool {
		if name == "_" {
			return true
		}
		if forbidden[name] || names[name] {
			return false
		}
		names[name] = true
		return true
	}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") || path.Dir(file.Path) != path.Dir(caller.unit.file.Path) {
			continue
		}
		u := units[file.Path]
		if u == nil {
			fs := token.NewFileSet()
			tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
			if err != nil {
				return false
			}
			u = &factUnit{file, tree, fs, factImports(tree)}
		}
		if u.tree.Name.Name != caller.unit.tree.Name.Name {
			return false
		}
		for _, imported := range u.tree.Imports {
			if imported.Name != nil && (imported.Name.Name == "." || imported.Name.Name == "string" || imported.Name.Name == "byte" || imported.Name.Name == "nil" || imported.Name.Name == "error") {
				return false
			}
		}
		for _, decl := range u.tree.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name != "init" && !declare(d.Name.Name) {
					return false
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch v := spec.(type) {
					case *ast.ValueSpec:
						for _, id := range v.Names {
							if !declare(id.Name) {
								return false
							}
						}
					case *ast.TypeSpec:
						if !declare(v.Name.Name) {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

func responseStringAssignments(fn factFunction, env map[*ast.Object]stringAffine, deps map[*ast.Object]stringDeps, globals map[*ast.Object]string) (map[*ast.Object]bool, bool) {
	written := map[*ast.Object]bool{}
	for _, stmt := range fn.decl.Body.List[:len(fn.decl.Body.List)-1] {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 || a.Tok != token.DEFINE && a.Tok != token.ASSIGN {
			return nil, false
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok || id.Obj == nil || id.Name == "_" {
			return nil, false
		}
		v, ok := affineString(a.Rhs[0], env)
		if !ok || len(v.prefix)+len(v.suffix) > 4096 {
			return nil, false
		}
		if deps != nil {
			dep := expressionStringDeps(a.Rhs[0], deps)
			if dep == nil {
				return nil, false
			}
			deps[id.Obj] = dep
		}
		env[id.Obj] = v
		if _, yes := globals[id.Obj]; yes {
			written[id.Obj] = true
			if !v.raw && !v.prior {
				globals[id.Obj] = v.prefix + v.suffix
			}
		}
	}
	return written, true
}

func responseStringStep(fn factFunction, param *ast.Ident, call *ast.CallExpr, globals map[*ast.Object]string, input string, success bool) (StringSequenceStep, bool) {
	env := map[*ast.Object]stringAffine{param.Obj: {prefix: input}}
	step := StringSequenceStep{Input: input, WriteSucceeds: success, Before: map[string]string{}, After: map[string]string{}}
	for obj, value := range globals {
		env[obj] = stringAffine{prefix: value}
		step.Before[obj.Name] = value
	}
	if _, ok := responseStringAssignments(fn, env, nil, globals); !ok {
		return step, false
	}
	value, ok := affineString(call.Args[0], env)
	if !ok || value.raw || value.prior || len(value.prefix)+len(value.suffix) > 4096 {
		return step, false
	}
	step.Written = value.prefix + value.suffix
	if success {
		payload := step.Written
		step.Returned = &payload
	}
	for obj, value := range globals {
		step.After[obj.Name] = value
	}
	return step, true
}

func responseStringConstraint(s Snapshot, fn factFunction, functions map[string][]factFunction, ref SDKReference) (ReviewDecisionConstraint, bool) {
	bad := ReviewDecisionConstraint{}
	if s.legacyResponseSequences || !sequenceEnabled(s) || !declaredSDKResponse(fn) || len(fn.decl.Body.List) < 2 || len(fn.decl.Body.List) > 128 {
		return bad, false
	}
	param, ok := responseStringParameter(fn.decl)
	if !ok {
		return bad, false
	}
	ret, ok := fn.decl.Body.List[len(fn.decl.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return bad, false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok {
		return bad, false
	}
	helper, ok := checkedResponseStringHelper(call, fn, functions, ref)
	if !ok || !responseStringScope(s, fn, helper.fn, functions) {
		return bad, false
	}
	globals := map[*ast.Object]string{}
	targets := map[*ast.Object]bool{}
	evidence := map[*ast.Object]Evidence{}
	for _, decl := range fn.unit.tree.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			typ, ok := v.Type.(*ast.Ident)
			if !ok || typ.Name != "string" || typ.Obj != nil || len(v.Values) != 0 {
				continue
			}
			for _, id := range v.Names {
				if id.Obj != nil && id.Name != "_" {
					globals[id.Obj] = ""
					targets[id.Obj] = true
					evidence[id.Obj] = fn.unit.evidence(id)
				}
			}
		}
	}
	if len(globals) == 0 || len(globals) > 8 || !globalsConfinedToFunction(s, fn, targets) {
		return bad, false
	}
	env := map[*ast.Object]stringAffine{param.Obj: {raw: true}}
	deps := map[*ast.Object]stringDeps{param.Obj: {}}
	for obj := range globals {
		env[obj] = stringAffine{prior: true}
		deps[obj] = stringDeps{obj: true}
	}
	written, ok := responseStringAssignments(fn, env, deps, globals)
	if !ok {
		return bad, false
	}
	value, ok := affineString(call.Args[0], env)
	used := expressionStringDeps(call.Args[0], deps)
	if !ok || !value.raw || used == nil {
		return bad, false
	}
	forward := &ResponseStringForwardFact{Caller: fn.decl.Name.Name, Helper: helper.fn.decl.Name.Name, Parameter: helper.param.Name, CallerCall: fn.unit.evidence(call), Argument: fn.unit.evidence(call.Args[0]), Write: helper.fn.unit.evidence(helper.write), ErrorReturn: helper.fn.unit.evidence(helper.guard.Body.List[0]), SuccessReturn: helper.fn.unit.evidence(helper.success), SamePayload: true}
	c := ReviewDecisionConstraint{Kind: "empty_globals_checked_response_string_value", ResponseForward: forward, SourceDigest: s.Digest, Evidence: fn.unit.evidence(fn.decl), Operation: forward.Write, Condition: helper.fn.unit.evidence(helper.guard), Scope: "Closed sequential source path and one same-package Response helper, literal SDK namespace/key, checked write error and identical attempted-write/success payload. Assume listed package strings empty initially and no external mutation. No source execution, router/shared-instance/concurrency, SDK runtime, ledger commit or rollback proof.", Obligation: "Use the actual helper/caller evidence. The helper checks the SDK error; the caller returns that Response. Do not attribute the read of prior state to an assignment-order fact or infer nonempty state from an arbitrary prior input. Copy required conditional case IDs; preserve original model text. A fixed prefix alone is not a proved history vulnerability."}
	if !value.prior && value.prefix == "" && value.suffix == "" && len(used) == 0 && len(written) > 0 {
		refs := []Evidence{}
		for obj := range written {
			refs = append(refs, evidence[obj])
		}
		sort.Slice(refs, func(i, j int) bool { return refs[i].Start < refs[j].Start })
		c.Kind = "sequential_response_input_copy"
		c.InputCopy = &InputCopyValueFact{Input: param.Name, Globals: refs, Expression: param.Name}
		c.Scope = "Closed sequential caller and checked Response helper write/return the current input independently of prior package-string values; all references to those globals are confined to this caller/declaration. SDK write success is conditional. No actual router/shared-instance/concurrency, ledger commit or rollback proof."
		c.Obligation = "This source path copies the current input before passing it to the checked Response helper. Do not retain a present CM-G03 historical-residue defect based on hypothetical future edits or unverified concurrency. Withdraw within this sequential source scope, or unresolved for unknown deployment impact. There are no precondition_cases for an input-copy constraint."
		return c, true
	}
	if !value.prior || len(used) == 0 || value.prefix == "" && value.suffix == "" {
		return bad, false
	}
	refs := []Evidence{}
	for obj := range used {
		e, ok := evidence[obj]
		if !ok {
			return bad, false
		}
		refs = append(refs, e)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Start < refs[j].Start })
	c.ZeroValue = &EmptyStringValueFact{Raw: param.Name, Prefix: value.prefix, Suffix: value.suffix, Globals: refs}
	c.ZeroValue.Expression = compactEmptyValue(c.ZeroValue)
	sequence := &StringSequenceFact{Version: ResponseStringSequenceVersion, Input: param.Name, Cases: []StringSequenceCase{}, Required: []string{}}
	for _, spec := range []struct {
		kind, prior string
		ok          bool
	}{{"PREVIOUS_EMPTY_INPUT", "", true}, {"PREVIOUS_NONEMPTY_INPUT", "prior", true}, {"PREVIOUS_EMPTY_INPUT_WRITE_FAILURE", "", false}, {"PREVIOUS_NONEMPTY_INPUT_WRITE_FAILURE", "prior", false}} {
		state := map[*ast.Object]string{}
		for obj := range globals {
			state[obj] = ""
		}
		first, ok := responseStringStep(fn, param, call, state, spec.prior, spec.ok)
		if !ok {
			return bad, false
		}
		second, ok := responseStringStep(fn, param, call, state, "current", true)
		if !ok {
			return bad, false
		}
		item := StringSequenceCase{Kind: spec.kind, Steps: []StringSequenceStep{first, second}}
		item.ID = "sc_" + Hash([]byte(ResponseStringSequenceVersion + "\x00" + s.Digest + "\x00" + string(JSON(c.Evidence)) + "\x00" + string(JSON(item))))[:32]
		sequence.Cases = append(sequence.Cases, item)
		if spec.ok {
			sequence.Required = append(sequence.Required, item.ID)
		}
	}
	c.Sequence = sequence
	if len(JSON(sequence)) > 8000 || len(sequencePreconditions(c)) > 7200 {
		return bad, false
	}
	return c, true
}
