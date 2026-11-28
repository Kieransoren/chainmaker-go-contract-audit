package audit

import (
	"go/ast"
	"go/token"
)

type discoveryFixedRange struct {
	Function  string                  `json:"function"`
	Parameter string                  `json:"parameter"`
	Condition string                  `json:"reject_condition"`
	Guard     authoritySourceLocation `json:"guard"`
	Min       int64                   `json:"continuation_min_inclusive"`
	Max       int64                   `json:"continuation_max_inclusive"`
}

const discoveryFixedRangeScope = "These source-checked helpers reject inputs outside the shown inclusive interval. Preserve the exact inequality and bounds. This describes only the helper. Trace callers and argument binding before claiming a missing check on another path."

func collectDiscoveryFixedRanges(s Snapshot, functions []sdkPathFunction194, files []*factUnit) []discoveryFixedRange {
	pkg := packageSyntax{valid: true}
	for _, u := range files {
		for _, name := range []string{"int64", "error", "nil"} {
			if u.tree.Scope.Lookup(name) != nil || u.imports[name] != "" || u.imports["."] != "" {
				return nil
			}
		}
		pkg.files = append(pkg.files, parsed{f: u.file, tree: u.tree, set: u.fs, imports: u.imports})
	}
	if !stableCallPackage(pkg) {
		return nil
	}
	var facts []discoveryFixedRange
	for _, fn := range functions {
		if fact, ok := discoveryFixedRangeForHelper(s, pkg, fn.factFunction); ok {
			facts = append(facts, fact)
		}
	}
	return facts
}

func discoveryFixedRangeForHelper(s Snapshot, pkg packageSyntax, f factFunction) (discoveryFixedRange, bool) {
	var result discoveryFixedRange
	fn, unit := f.decl, f.unit
	params := fn.Type.Params.List
	if fn.Recv != nil || fn.Type.TypeParams != nil || len(params) != 1 || len(params[0].Names) != 1 ||
		!namedBuiltinR03(params[0].Type, "int64") || !delegatedErrorResult(fn) || len(fn.Body.List) != 2 {
		return result, false
	}
	guard, ok := fn.Body.List[0].(*ast.IfStmt)
	done, returns := fn.Body.List[1].(*ast.ReturnStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 ||
		!returns || len(done.Results) != 1 || !namedBuiltinR03(done.Results[0], "nil") {
		return result, false
	}
	cond, binary := unparen217(guard.Cond).(*ast.BinaryExpr)
	reject, denied := guard.Body.List[0].(*ast.ReturnStmt)
	p := parsed{f: unit.file, tree: unit.tree, set: unit.fs, imports: unit.imports}
	if !binary || cond.Op != token.LOR || !denied || len(reject.Results) != 1 || !delegatedNonNilError(pkg, p, reject.Results[0], nil, 0) {
		return result, false
	}
	id := params[0].Names[0]
	a, lo, aOK := rangeComparisonWithConstant(cond.X, id, discoveryInt64Bound)
	b, hi, bOK := rangeComparisonWithConstant(cond.Y, id, discoveryInt64Bound)
	if !aOK || !bOK || a == b {
		return result, false
	}
	if a == "upper" {
		lo, hi = hi, lo
	}
	location, condition := unit.evidence(guard), unit.evidence(guard.Cond)
	if lo > hi || ValidateEvidence(s, location) != nil || ValidateEvidence(s, condition) != nil {
		return result, false
	}
	return discoveryFixedRange{fn.Name.Name, id.Name, condition.Quote, authorityLocation(location), lo, hi}, true
}

// The binding must resolve to an ordinary, explicit Go constant declaration.
// The only conversion is the builtin signed int64 conversion of a literal.
func discoveryInt64Bound(expr ast.Expr) (int64, bool) {
	if id, ok := unparen217(expr).(*ast.Ident); ok {
		if id.Obj == nil || id.Obj.Kind != ast.Con {
			return 0, false
		}
		decl, ok := id.Obj.Decl.(*ast.ValueSpec)
		if !ok || len(decl.Names) != 1 || len(decl.Values) != 1 ||
			(decl.Type != nil && !namedBuiltinR03(decl.Type, "int64")) {
			return 0, false
		}
		expr = decl.Values[0]
	}
	if cast, ok := unparen217(expr).(*ast.CallExpr); ok {
		if len(cast.Args) != 1 || !namedBuiltinR03(cast.Fun, "int64") || cast.Ellipsis.IsValid() {
			return 0, false
		}
		expr = cast.Args[0]
	}
	return rangeLiteral232(expr)
}

func (s *unifiedSession) withDiscoveryFixedRanges(stage, prompt string, input map[string]interface{}, limit int) (string, map[string]interface{}) {
	if stage != "discovery" || s.q.DisableDiscoveryEvidenceBindingForEvaluation || len(s.source.discoveryFixedRanges) == 0 {
		return prompt, input
	}
	context := struct {
		Scope  string                `json:"scope"`
		Guards []discoveryFixedRange `json:"guards"`
	}{discoveryFixedRangeScope, s.source.discoveryFixedRanges}
	return s.withOptionalSourceContext(stage, prompt, input, limit, "host_numeric_range_checks", context)
}
