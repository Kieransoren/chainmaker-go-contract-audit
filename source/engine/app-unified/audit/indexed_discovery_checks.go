package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const scopedCheckedParse = "SCOPED_PARSE_FAILURE_PATH_PRESENT"

var missingParseBranch = regexp.MustCompile(`(?i)^(?:the code does not handle the error returned by strconv\.(?:Atoi|ParseInt|ParseUint)\b|numeric parsing error handling is missing\b|(?:整数|数值)解析错误(?:未处理|没有处理))`)

func indexedCandidateChecks(source Snapshot, f Finding, sdk SDKReference) []string {
	checks := candidateChecks(source, f, sdk)
	if indexedCommentLine(source, f.Evidence) {
		checks = append(checks, "SCOPED_COMMENT_CANNOT_SUPPORT_FINDING")
	}
	reason := strings.TrimRight(strings.TrimSpace(strings.ToLower(f.Reason)), ".。")
	if len(reason) >= 31 && strings.Contains(strings.ToLower(categoryContract), reason) {
		checks = append(checks, "SCOPED_ONLY_REPEATS_CATEGORY")
	}
	if f.Category == "CM-G05" && missingParseBranch.MatchString(f.Reason) && checkedParserBranch(source, f.Evidence, sdk) {
		checks = append(checks, scopedCheckedParse)
	}
	sort.Strings(checks)
	return checks
}

func indexedCommentLine(source Snapshot, e Evidence) bool {
	text := strings.TrimSpace(e.Quote)
	if text == "" {
		return false
	}
	start := e.Start + strings.Index(e.Quote, text)
	end := start + len(text)
	for _, file := range source.Manifest.Files {
		if file.Path != e.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.ParseComments)
		if err != nil {
			return false
		}
		for _, group := range tree.Comments {
			for _, comment := range group.List {
				if fs.PositionFor(comment.Pos(), false).Offset <= start && fs.PositionFor(comment.End(), false).Offset >= end {
					return true
				}
			}
		}
		return false
	}
	return false
}

// Look for the assignment and its immediately following checked branch. The
// proof only contradicts a missing-error-handling claim on that exact parse.
// It does not certify any range, fallback policy or downstream arithmetic.
func checkedParserBranch(source Snapshot, e Evidence, sdk SDKReference) bool {
	for _, f := range source.Manifest.Files {
		if f.Path != e.File {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, f.Path, f.Data, 0)
		if err != nil {
			return false
		}
		p := parsed{f: f, tree: tree, set: fs, imports: factImports(tree)}
		found := false
		ast.Inspect(tree, func(node ast.Node) bool {
			block, ok := node.(*ast.BlockStmt)
			if !ok || len(block.List) < 2 || found {
				return !found
			}
			for i, stmt := range block.List[:len(block.List)-1] {
				assignment, ok := stmt.(*ast.AssignStmt)
				guard, checked := block.List[i+1].(*ast.IfStmt)
				if !ok || !checked || fs.PositionFor(stmt.Pos(), false).Offset < e.Start || fs.PositionFor(stmt.End(), false).Offset > e.End {
					continue
				}
				if checkedParseStatements(source, p, assignment, guard, sdk) {
					found = true
					return false
				}
			}
			return !found
		})
		return found
	}
	return false
}

func checkedParseStatements(source Snapshot, p parsed, a *ast.AssignStmt, guard *ast.IfStmt, sdk SDKReference) bool {
	if (a.Tok != token.DEFINE && a.Tok != token.ASSIGN) || len(a.Lhs) != 2 || len(a.Rhs) != 1 ||
		guard.Init != nil || guard.Else != nil || len(guard.Body.List) == 0 || p.tree.Scope.Lookup("nil") != nil {
		return false
	}
	parsedValue, hasValue := a.Lhs[0].(*ast.Ident)
	errorValue, hasError := a.Lhs[1].(*ast.Ident)
	call, direct := a.Rhs[0].(*ast.CallExpr)
	if !hasValue || !hasError || errorValue.Obj == nil || !direct || !guardComparison(guard.Cond, errorValue, nilLiteral) {
		return false
	}
	switch p.symbol(call.Fun) {
	case "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint":
	default:
		return false
	}
	switch outcome := guard.Body.List[len(guard.Body.List)-1].(type) {
	case *ast.ReturnStmt:
		for _, result := range outcome.Results {
			if sameID211(result, errorValue) {
				return true
			}
		}
		// The response expression proves an early return, with the named
		// helper independently verified in the declared module source.
		declaredHelper := sdk.Status == sdk230DeclaredReference && sdk.DeclaredVersion == sdk230Version && sdk.InterfaceSHA == sdk230InterfaceSHA
		if len(outcome.Results) == 1 && (sdkHasStringErrorHelper(sdk) || declaredHelper) {
			response, ok := outcome.Results[0].(*ast.CallExpr)
			return ok && len(response.Args) == 1 && p.symbol(response.Fun) == storeRoleSDKPackage+".Error"
		}
	case *ast.AssignStmt:
		if outcome.Tok == token.ASSIGN && len(outcome.Lhs) == 1 && len(outcome.Rhs) == 1 && sameID211(outcome.Lhs[0], parsedValue) {
			switch val := outcome.Rhs[0].(type) {
			case *ast.BasicLit:
				return val.Kind == token.INT
			case *ast.Ident:
				if val.Obj != nil {
					return val.Obj.Kind == ast.Con
				}
				return p.imports["."] == "" && hasPackageIntegerDefault(source, p.tree.Name.Name, val.Name)
			}
		}
	}
	return false
}

func hasPackageIntegerDefault(source Snapshot, packageName, name string) bool {
	count := 0
	for _, file := range source.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil || tree.Name.Name != packageName || !unconditionalGoFile(file, fs.PositionFor(tree.Package, false).Offset) {
			return false
		}
		obj := tree.Scope.Lookup(name)
		if obj == nil {
			continue
		}
		spec, ok := obj.Decl.(*ast.ValueSpec)
		if obj.Kind != ast.Con || !ok || len(spec.Names) != len(spec.Values) {
			return false
		}
		for i, signed := range spec.Names {
			if signed.Name != name {
				continue
			}
			value, ok := spec.Values[i].(*ast.BasicLit)
			if !ok || value.Kind != token.INT {
				return false
			}
			count++
		}
	}
	return count == 1
}
