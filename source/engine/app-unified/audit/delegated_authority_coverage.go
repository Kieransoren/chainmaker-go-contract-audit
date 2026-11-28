package audit

import (
	"go/ast"
	"go/token"
	"sort"
)

const delegatedAuthorityReview = "DELEGATED_AUTHORITY_PATH_REVIEW_REQUIRED"

type delegatedInvocation struct {
	owner ruleFunction
	call  *ast.CallExpr
}

type delegatedCase struct {
	owner    ruleFunction
	dispatch *ast.SwitchStmt
	clause   *ast.CaseClause
	forwards []delegatedInvocation
	selector Evidence
}

func (c delegatedCase) evidence() []Evidence {
	var route []Evidence
	for _, hop := range c.forwards {
		route = append(route, detectionEvidence(hop.owner.p, hop.call))
	}
	return append(route, c.selector)
}

// Record an unresolved scope only after binding the public method argument to
// its actual case selector. A routed case alone does not establish the path to
// a write, the identity provenance, or the effectiveness of a guard.
func markDelegatedAuthorityCoverage(source Snapshot, files []parsed, policy Policy, ref SDKReference, ruleset string, r *ScanResult) {
	if len(policy.Protected) == 0 || !storeRolePackageStable(files) {
		return
	}
	routes := findDelegatedMethodCases(files)
	covered := map[string]bool{}
	for _, row := range r.SecurityPaths {
		if row.Category == "CM-G06" {
			covered[row.Entry] = true
		}
	}
	var selected []string
	for method := range routes {
		if policy.Protected[method] != "" && !covered[method] {
			selected = append(selected, method)
		}
	}
	sort.Strings(selected)
	for _, method := range selected {
		path := SecurityPath{Category: "CM-G06", Entry: method,
			Status: delegatedAuthorityReview, Route: routes[method].evidence(), Effects: []Evidence{}}
		if ruleset != legacyDetectionRulesR22 {
			bindDelegatedOrganization(source, files, ref, routes[method], policy.Protected[method], ruleset, &path)
		}
		r.SecurityPaths = append(r.SecurityPaths, path)
		r.Diagnostics = append(r.Diagnostics, Diagnostic{"rules", "DELEGATED_AUTHORITY_PATH_UNRESOLVED",
			"已定位受保护入口 " + method + " 的分派路径。写入前鉴权及其对应状态操作需复核。"})
	}
	if len(selected) != 0 {
		r.Coverage[5].Status = "NEEDS_SOURCE_REVIEW"
	}
}

func findDelegatedMethodCases(files []parsed) map[string]delegatedCase {
	var entry ruleFunction
	for _, p := range files {
		for _, d := range p.tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "InvokeContract" || receiverType(fn) == "" || fn.Body == nil {
				continue
			}
			if entry.fn != nil {
				return nil
			}
			entry = ruleFunction{p, fn}
		}
	}
	if entry.fn == nil || len(entry.fn.Body.List) != 1 || entry.fn.Type.Params.NumFields() != 1 {
		return nil
	}
	p := entry.p
	u := factUnit{p.f, p.tree, p.set, p.imports}
	if !responseType222(factFunction{&u, entry.fn}) {
		return nil
	}
	param := entry.fn.Type.Params.List[0]
	name, stringParam := param.Type.(*ast.Ident)
	if len(param.Names) != 1 || !stringParam || name.Name != "string" || name.Obj != nil {
		return nil
	}
	ret, ok := entry.fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || delegatedMethodModified(ret, param.Names[0]) {
		return nil
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok {
		return nil
	}
	helper, forwarded, ok := delegatedMethodTarget(entry, call, param.Names[0])
	if !ok {
		return nil
	}
	return delegatedMethodCases(helper, forwarded, []delegatedInvocation{{entry, call}}, 0)
}

func delegatedMethodTarget(owner ruleFunction, call *ast.CallExpr, method *ast.Ident) (ruleFunction, *ast.Ident, bool) {
	if method.Obj == nil || call.Ellipsis.IsValid() {
		return ruleFunction{}, nil, false
	}
	target, found := owner.p.guardDefinition(owner.fn, call.Fun)
	if !found || target.fn == owner.fn || target.fn.Body == nil || target.fn.Type.TypeParams != nil ||
		target.fn.Type.Params.NumFields() != len(call.Args) || len(target.fn.Body.List) > 60 {
		return ruleFunction{}, nil, false
	}
	var forwarded *ast.Ident
	i := 0
	for _, param := range target.fn.Type.Params.List {
		for _, name := range param.Names {
			if sameID211(call.Args[i], method) {
				base, ok := param.Type.(*ast.Ident)
				if forwarded != nil || !ok || base.Name != "string" || base.Obj != nil {
					return ruleFunction{}, nil, false
				}
				forwarded = name
			}
			i++
		}
	}
	return target, forwarded, forwarded != nil
}

func delegatedMethodCases(owner ruleFunction, method *ast.Ident, route []delegatedInvocation, depth int) map[string]delegatedCase {
	if depth >= 4 {
		return nil
	}
	for _, stmt := range owner.fn.Body.List {
		if dispatch, ok := stmt.(*ast.SwitchStmt); ok {
			if dispatch.Init != nil || !sameID211(dispatch.Tag, method) {
				return nil
			}
			out := make(map[string]delegatedCase)
			for _, raw := range dispatch.Body.List {
				clause := raw.(*ast.CaseClause)
				for _, choice := range clause.List {
					entry, ok := literalString(choice)
					if !ok {
						continue
					}
					if _, duplicate := out[entry]; duplicate {
						return nil
					}
					out[entry] = delegatedCase{owner, dispatch, clause, route, detectionEvidence(owner.p, choice)}
				}
			}
			return out
		}
		if delegatedMethodModified(stmt, method) {
			return nil
		}
		var expr ast.Expr
		switch line := stmt.(type) {
		case *ast.AssignStmt:
			if len(line.Rhs) == 1 {
				expr = line.Rhs[0]
			}
		case *ast.ReturnStmt:
			if len(line.Results) == 1 {
				expr = line.Results[0]
			}
		case *ast.IfStmt:
			if line.Init != nil || line.Else != nil || len(line.Body.List) == 0 {
				return nil
			}
			if _, ok := line.Body.List[len(line.Body.List)-1].(*ast.ReturnStmt); !ok {
				return nil
			}
		case *ast.DeclStmt:
			decl, ok := line.Decl.(*ast.GenDecl)
			if !ok || decl.Tok != token.VAR {
				return nil
			}
			for _, spec := range decl.Specs {
				if len(spec.(*ast.ValueSpec).Values) != 0 {
					return nil
				}
			}
		default:
			return nil
		}
		if call, ok := expr.(*ast.CallExpr); ok {
			if next, forwarded, ok := delegatedMethodTarget(owner, call, method); ok {
				return delegatedMethodCases(next, forwarded, append(route, delegatedInvocation{owner, call}), depth+1)
			}
		}
		if _, returned := stmt.(*ast.ReturnStmt); returned {
			return nil
		}
	}
	return nil
}

func delegatedMethodModified(stmt ast.Stmt, method *ast.Ident) bool {
	stable := true
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, target := range x.Lhs {
				stable = stable && !sameID211(target, method)
			}
		case *ast.UnaryExpr:
			stable = stable && !(x.Op == token.AND && sameID211(x.X, method))
		case *ast.LabeledStmt, *ast.BranchStmt, *ast.GoStmt, *ast.DeferStmt:
			stable = false
		}
		return stable
	})
	return !stable
}
