package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Conditional source value, not a claim about transaction routing, execution,
// business validity, or whether this function is the first function invoked.
type EmptyStringValueFact struct {
	EmptyAliases []string   `json:"empty_value_aliases,omitempty"`
	Raw          string     `json:"input_parameter"`
	Prefix       string     `json:"prefix"`
	Suffix       string     `json:"suffix"`
	Expression   string     `json:"written_and_success_payload_expression"`
	Globals      []Evidence `json:"globals_assumed_empty"`
}

type stringAffine struct {
	prefix, suffix string
	raw, prior     bool
}

func affineString(e ast.Expr, env map[*ast.Object]stringAffine) (stringAffine, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return affineString(x.X, env)
	case *ast.Ident:
		v, ok := env[x.Obj]
		return v, ok && x.Obj != nil
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return stringAffine{}, false
		}
		v, err := strconv.Unquote(x.Value)
		return stringAffine{prefix: v}, err == nil && len(v) <= 4096
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return stringAffine{}, false
		}
		a, ok := affineString(x.X, env)
		b, yes := affineString(x.Y, env)
		if !ok || !yes || a.raw && b.raw || len(a.prefix)+len(a.suffix)+len(b.prefix)+len(b.suffix) > 4096 {
			return stringAffine{}, false
		}
		if a.raw {
			return stringAffine{a.prefix, a.suffix + b.prefix, true, a.prior || b.prior}, true
		}
		return stringAffine{a.prefix + b.prefix, b.suffix, b.raw, a.prior || b.prior}, true
	}
	return stringAffine{}, false
}

// PutState's third argument, either direct or through one transparent helper.
// No callbacks, conditional helpers, unknown types, variadics, or recursion.
func affineWrite(c *ast.CallExpr, u *factUnit, functions map[string][]factFunction, ref SDKReference, env map[*ast.Object]stringAffine) (stringAffine, bool) {
	if sdkCallName(c, u.imports) == "PutState" && len(c.Args) == 3 && ref.Methods["PutState"] != "" {
		for _, key := range c.Args[:2] {
			v, ok := key.(*ast.BasicLit)
			if !ok || v.Kind != token.STRING {
				return stringAffine{}, false
			}
		}
		return affineString(c.Args[2], env)
	}
	id, ok := c.Fun.(*ast.Ident)
	if !ok || (id.Obj != nil && id.Obj.Kind != ast.Fun) {
		return stringAffine{}, false
	}
	fs := functions[id.Name]
	if len(fs) != 1 || !constrainedWrite(c, u, functions, ref) {
		return stringAffine{}, false
	}
	f := fs[0]
	bindings := map[*ast.Object]stringAffine{}
	at := 0
	for _, field := range f.decl.Type.Params.List {
		typ, ok := field.Type.(*ast.Ident)
		if !ok || typ.Name != "string" || typ.Obj != nil {
			return stringAffine{}, false
		}
		for _, name := range field.Names {
			if at >= len(c.Args) {
				return stringAffine{}, false
			}
			v, ok := affineString(c.Args[at], env)
			if !ok {
				return stringAffine{}, false
			}
			bindings[name.Obj] = v
			at++
		}
	}
	if at != len(c.Args) {
		return stringAffine{}, false
	}
	direct := f.decl.Body.List[0].(*ast.ReturnStmt).Results[0].(*ast.CallExpr)
	if sdkCallName(direct, f.unit.imports) != "PutState" || len(direct.Args) != 3 {
		return stringAffine{}, false
	}
	for _, key := range direct.Args[:2] {
		v, ok := key.(*ast.BasicLit)
		if !ok || v.Kind != token.STRING {
			return stringAffine{}, false
		}
	}
	return affineString(direct.Args[2], bindings)
}

func emptyStringConstraint(fn factFunction, functions map[string][]factFunction, ref SDKReference, enrich bool, copySource *Snapshot) (ReviewDecisionConstraint, bool) {
	f, u := fn.decl, fn.unit
	if enrich && len(f.Body.List) > 512 {
		return ReviewDecisionConstraint{}, false
	}
	if f.Type.Params == nil || len(f.Type.Params.List) != 1 || len(f.Type.Params.List[0].Names) != 1 {
		return ReviewDecisionConstraint{}, false
	}
	p := f.Type.Params.List[0]
	typ, ok := p.Type.(*ast.Ident)
	if !ok || typ.Name != "string" || typ.Obj != nil {
		return ReviewDecisionConstraint{}, false
	}
	env := map[*ast.Object]stringAffine{p.Names[0].Obj: {raw: true}}
	deps := map[*ast.Object]stringDeps{}
	globalEvidence := map[*ast.Object]Evidence{}
	writtenGlobals := map[*ast.Object]bool{}
	globals := []Evidence{}
	for _, decl := range u.tree.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			t, ok := v.Type.(*ast.Ident)
			if !ok || t.Name != "string" || t.Obj != nil || len(v.Values) != 0 {
				continue
			}
			for _, id := range v.Names {
				env[id.Obj] = stringAffine{prior: true}
				deps[id.Obj] = stringDeps{id.Obj: true}
				globalEvidence[id.Obj] = u.evidence(id)
				globals = append(globals, u.evidence(id))
			}
		}
	}
	if len(globals) == 0 {
		return ReviewDecisionConstraint{}, false
	}
	var written stringAffine
	var writtenDeps stringDeps
	aliases := map[string]stringDeps{}
	rememberEmpty := func(expr ast.Expr) {
		if !enrich {
			return
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				v, yes := env[id.Obj]
				if yes && v.prior && !v.raw && v.prefix == "" && v.suffix == "" {
					aliases[id.Name] = deps[id.Obj]
				}
			}
			return true
		})
	}
	var operation Evidence
	seenWrite := false
	for i, stmt := range f.Body.List {
		if a, ok := stmt.(*ast.AssignStmt); ok && !seenWrite {
			if len(a.Lhs) != 1 || len(a.Rhs) != 1 || (a.Tok != token.DEFINE && a.Tok != token.ASSIGN) {
				return ReviewDecisionConstraint{}, false
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if !ok || id.Name == "_" || id.Obj == nil {
				return ReviewDecisionConstraint{}, false
			}
			v, ok := affineString(a.Rhs[0], env)
			if !ok {
				return ReviewDecisionConstraint{}, false
			}
			if v.raw && v.prior {
				rememberEmpty(a.Rhs[0])
			}
			if enrich {
				deps[id.Obj] = expressionStringDeps(a.Rhs[0], deps)
				if deps[id.Obj] == nil {
					return ReviewDecisionConstraint{}, false
				}
			}
			if _, global := globalEvidence[id.Obj]; global {
				writtenGlobals[id.Obj] = true
			}
			env[id.Obj] = v
			continue
		}
		if c, ok := checkedCall(stmt, u); ok && !seenWrite {
			v, ok := affineWrite(c, u, functions, ref, env)
			if !ok {
				return ReviewDecisionConstraint{}, false
			}
			written = v
			if enrich {
				writtenDeps = writtenStringDeps(c, u, functions, deps)
				if writtenDeps == nil {
					return ReviewDecisionConstraint{}, false
				}
			}
			for _, arg := range c.Args {
				rememberEmpty(arg)
			}
			seenWrite = true
			operation = u.evidence(c)
			continue
		}
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok || !seenWrite || i != len(f.Body.List)-1 || len(ret.Results) != 1 {
			return ReviewDecisionConstraint{}, false
		}
		c, ok := ret.Results[0].(*ast.CallExpr)
		if !ok || len(c.Args) != 1 {
			return ReviewDecisionConstraint{}, false
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Success" {
			return ReviewDecisionConstraint{}, false
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Obj != nil || u.imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			return ReviewDecisionConstraint{}, false
		}
		bytes, ok := c.Args[0].(*ast.CallExpr)
		if !ok || len(bytes.Args) != 1 {
			return ReviewDecisionConstraint{}, false
		}
		array, ok := bytes.Fun.(*ast.ArrayType)
		if !ok || array.Len != nil {
			return ReviewDecisionConstraint{}, false
		}
		elem, ok := array.Elt.(*ast.Ident)
		if !ok || elem.Name != "byte" || elem.Obj != nil {
			return ReviewDecisionConstraint{}, false
		}
		value, ok := affineString(bytes.Args[0], env)
		if !ok || !value.raw || value != written {
			return ReviewDecisionConstraint{}, false
		}
		if copySource != nil && !value.prior && value.prefix == "" && value.suffix == "" {
			retDeps := expressionStringDeps(bytes.Args[0], deps)
			if retDeps == nil || len(retDeps) != 0 || len(writtenDeps) != 0 || !globalsConfinedToFunction(*copySource, fn, writtenGlobals) {
				return ReviewDecisionConstraint{}, false
			}
			writes := []Evidence{}
			for obj := range writtenGlobals {
				writes = append(writes, globalEvidence[obj])
			}
			sort.Slice(writes, func(i, j int) bool { return writes[i].Start < writes[j].Start })
			return ReviewDecisionConstraint{Kind: "sequential_input_copy", InputCopy: &InputCopyValueFact{p.Names[0].Name, writes, p.Names[0].Name}, Evidence: u.evidence(f), Operation: operation, Condition: u.evidence(ret), Scope: "Closed straight-line source path, sequential evaluation and successful SDK write. Written globals have no references outside this function/declaration. Written/returned input has no prior-global dependency. Does not prove actual SDK concurrency, routing, ledger commit/rollback or whole-contract safety.", Obligation: "Do not accept a present CM-G03 defect on historical residue in this proved sequential path. Future edits and unverified concurrent execution are not evidence of that current sequential defect. Withdraw within the stated source scope, or unresolved for unverified deployment impact; never invent SDK single-thread guarantees."}, true
		}
		if !value.prior || (value.prefix == "" && value.suffix == "") {
			return ReviewDecisionConstraint{}, false
		}
		var used stringDeps
		if enrich {
			used = expressionStringDeps(bytes.Args[0], deps)
			if used == nil {
				return ReviewDecisionConstraint{}, false
			}
			for obj := range writtenDeps {
				used[obj] = true
			}
			if len(used) > 64 {
				return ReviewDecisionConstraint{}, false
			}
			globals = nil
			for obj := range used {
				e, ok := globalEvidence[obj]
				if !ok {
					return ReviewDecisionConstraint{}, false
				}
				globals = append(globals, e)
			}
			if len(globals) == 0 {
				return ReviewDecisionConstraint{}, false
			}
		}
		sort.Slice(globals, func(i, j int) bool { return globals[i].Start < globals[j].Start })
		expr := strconv.Quote(value.prefix) + "+" + p.Names[0].Name + "+" + strconv.Quote(value.suffix)
		fact := &EmptyStringValueFact{Raw: p.Names[0].Name, Prefix: value.prefix, Suffix: value.suffix, Expression: expr, Globals: globals}
		if enrich {
			for name, origins := range aliases {
				bound := len(origins) > 0
				for obj := range origins {
					bound = bound && used[obj]
				}
				if bound {
					fact.EmptyAliases = append(fact.EmptyAliases, name)
				}
			}
			sort.Strings(fact.EmptyAliases)
			fact.Expression = compactEmptyValue(fact)
		}
		return ReviewDecisionConstraint{Kind: "empty_globals_checked_string_value", Evidence: u.evidence(f), Operation: operation, Condition: u.evidence(ret), ZeroValue: fact, Scope: "Conditional straight-line source calculation assuming the listed package strings are empty at function entry and PutState succeeds. No execution, router, commit, initial-call timing or business-validity proof.", Obligation: "If describing the first/empty-prior call as benign or unaffected, explicitly explain the computed nonempty prefix/suffix in the final field; distinguish absence of historical dependence from equality to the current input. Copy the bound value expression if needed. Do not infer a vulnerability merely from a prefix."}, true
	}
	return ReviewDecisionConstraint{}, false
}

var firstCallBenign = regexp.MustCompile(`(?:首次|第一次|初次)[^。；;\n]{0,55}(?:不体现|不触发|不存在该|没有该|无偏差|不受影响)`)

func emptyValueFieldFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if c := boundStringSequence(s, f); c != nil {
		f.Preconditions = sequencePreconditions(*c)
	}
	if s.legacyDomainReview || f.Category != "CM-G03" {
		return nil
	}
	out := []RepairFieldFailure{}
	for _, c := range decisionConstraints(s, f) {
		if c.ZeroValue == nil {
			continue
		}
		if !s.legacyReviewBounds {
			compact := strings.NewReplacer(" ", "", "`", "", "\t", "")
			covered := strings.Contains(compact.Replace(f.Reason+"\n"+f.Preconditions), c.ZeroValue.Expression)
			if !s.legacySemanticBounds {
				covered = independentEmptyValueCase(f.Reason+"\n"+f.Preconditions, c.ZeroValue)
			}
			if modernTextBounds(s) {
				covered = scopedEmptyCase(f.Reason+"\n"+f.Preconditions, c.ZeroValue)
			}
			if !covered {
				out = append(out, RepairFieldFailure{"preconditions", "EMPTY_GLOBAL_VALUE_CASE_NOT_EXPLAINED", f.Preconditions})
			}
			previousNonempty := regexp.MustCompile(`(?:前次|前一次|上次|先前)(?:调用)?[^。；;\n]{0,12}(?:非空|不为空|!=\s*""|非空字符串)`)
			for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
				if modernTextBounds(s) {
					text := compact.Replace(v.text)
					if inferredGlobalNonempty(c, text) && !previousNonempty.MatchString(text) && !explicitPriorInputNonempty(text, c.ZeroValue.Raw) {
						out = append(out, RepairFieldFailure{v.field, "EMPTY_GLOBAL_NONEMPTY_PRIOR_NOT_ESTABLISHED", v.text})
					}
				}
				for _, alias := range c.ZeroValue.EmptyAliases {
					pattern := regexp.MustCompile(`(?:此时|因此|故|所以)` + regexp.QuoteMeta(alias) + `(?:为|必定|必然)?(?:非空|不为空)`)
					text := compact.Replace(v.text)
					qualified := previousNonempty.MatchString(text) || (modernTextBounds(s) && explicitPriorInputNonempty(text, c.ZeroValue.Raw))
					if pattern.MatchString(text) && !qualified {
						out = append(out, RepairFieldFailure{v.field, "EMPTY_GLOBAL_NONEMPTY_PRIOR_NOT_ESTABLISHED", v.text})
					}
				}
			}
		}
		for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
			if firstCallBenign.MatchString(v.text) && !strings.Contains(strings.NewReplacer(" ", "", "`", "").Replace(v.text), c.ZeroValue.Expression) {
				out = append(out, RepairFieldFailure{v.field, "EMPTY_GLOBAL_VALUE_EXPLANATION_REQUIRED", v.text})
			}
		}
	}
	return out
}
