package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

func usesObjectRoleEchoes(version string) bool {
	return usesDiscoveryDismissals(version) || version == legacyDetectionRulesR71 || version == legacyDetectionRulesR70 || version == legacyDetectionRulesR69 || version == legacyDetectionRulesR68
}

const checkedOperationPrompt = " source_operation_checks lists source syntax verified by the host. Each row names the exact function, call or local assignment line, and immediate returning failure branch. Use the same AST branch and scope when considering a new finding; a newly bound local is not package state at its declaration, and a handled result is not itself evidence of a discarded result. policy_paths is limited to the declared entry and its proven effects. Verify other potential risks in the full source. If you have no additional source-supported candidate, return an empty findings array."

type checkedOperation struct {
	File       string `json:"file"`
	Function   string `json:"function"`
	Operation  string `json:"operation"`
	StartLine  int    `json:"line"`
	RejectLine int    `json:"failure_branch_line"`
	ReturnLine int    `json:"return_line"`
	Local      string `json:"new_local,omitempty"`
}

type objectEntryObservation struct {
	Entry string `json:"entry"`
	State string `json:"state"`
	File  string `json:"file"`
	Line  int    `json:"effect_line"`
}

func addCheckedOperationContext(s Snapshot, scan ScanResult, prompt string, input map[string]interface{}, limit int) (string, map[string]interface{}) {
	checks := checkedOperations(s)
	var paths []objectEntryObservation
	for _, p := range scan.SecurityPaths {
		if p.StoreRole != nil && p.StoreRole.ObjectInput != nil && (p.Status == storeRolePathPresent || p.Status == storeRolePathMissing) && len(p.Effects) == 1 {
			paths = append(paths, objectEntryObservation{p.Entry, p.Status, p.Effects[0].File, p.Effects[0].StartLine})
		}
	}
	if len(checks) == 0 && len(paths) == 0 {
		return prompt, input
	}
	next := make(map[string]interface{}, len(input)+1)
	for k, v := range input {
		next[k] = v
	}
	promptWithChecks := prompt + checkedOperationPrompt
	if len(checks) > 20 {
		checks = checks[:20]
	}
	for limitRows := len(checks); limitRows >= 0; limitRows-- {
		if limitRows == 0 && len(paths) == 0 {
			break
		}
		next["source_operation_checks"] = map[string]interface{}{"checked_operations": checks[:limitRows], "policy_paths": paths}
		if packageContextFits(promptWithChecks, next, limit) {
			return promptWithChecks, next
		}
	}
	return prompt, input
}

func checkedOperations(s Snapshot) []checkedOperation {
	reference := detectionSDKForSnapshot(s)
	if reference.Status != "DECLARED_VERSION_MATCH" || reference.DeclaredVersion != "v2.3.2" ||
		Hash(storeMapSDK232) != storeRoleSDKSourceSHA || !storeRolePinnedModule(s, storeRoleSDK, "v2.3.2", storeRoleSDKSum) {
		return nil
	}
	utilities := storeRolePinnedModule(s, storeRoleUtilities, storeRoleUtilityVersion, storeRoleUtilitySum)
	var checks []checkedOperation
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") || strings.Contains(file.Path, "/") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, parser.ParseComments)
		if err != nil {
			return nil
		}
		from := parsed{f: file, tree: tree, set: fs, imports: factImports(tree)}
		if from.imports["."] != "" || !unconditionalGoFile(file, fs.Position(tree.Package).Offset) ||
			tree.Scope.Lookup("nil") != nil || tree.Scope.Lookup("error") != nil {
			return nil
		}
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for i := 0; i+1 < len(fn.Body.List); i++ {
				if row, ok := checkedOperationPair(from, fn, fn.Body.List[i], fn.Body.List[i+1], utilities); ok {
					checks = append(checks, row)
				}
			}
		}
	}
	sort.SliceStable(checks, func(i, j int) bool {
		// Preserve source ordering within each kind and prioritize arithmetic rows
		// over repeated constructor calls when the prompt has a smaller budget.
		return strings.HasPrefix(checks[i].Operation, "safemath.") && !strings.HasPrefix(checks[j].Operation, "safemath.")
	})
	return checks
}

func checkedOperationPair(p parsed, fn *ast.FuncDecl, raw, next ast.Stmt, utilities bool) (checkedOperation, bool) {
	var row checkedOperation
	asn, ok := raw.(*ast.AssignStmt)
	if !ok || asn.Tok != token.DEFINE || len(asn.Lhs) != 2 || len(asn.Rhs) != 1 {
		return row, false
	}
	call, ok := asn.Rhs[0].(*ast.CallExpr)
	result, valid := asn.Lhs[1].(*ast.Ident)
	if !ok || !valid || call.Ellipsis.IsValid() || !localLedgerVar(result, fn) || result.Name == "_" {
		return row, false
	}
	branch, ok := next.(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return row, false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || !checkedFailureReturn(p, fn, ret.Results[0]) {
		return row, false
	}
	symbol := p.symbol(call.Fun)
	switch symbol {
	case storeRoleSDKPackage + ".NewStoreMap":
		if len(call.Args) != 3 || !guardComparison(branch.Cond, result, nilLiteral) {
			return row, false
		}
		row.Operation = "sdk.NewStoreMap"
		value, ok := asn.Lhs[0].(*ast.Ident)
		if ok && value.Name != "_" && value.Obj != nil && value.Obj.Decl == asn && localLedgerVar(value, fn) {
			row.Local = value.Name
		}
	case storeRoleUtilities + "/safemath.SafeAdd", storeRoleUtilities + "/safemath.SafeSub":
		not, ok := unparen217(branch.Cond).(*ast.UnaryExpr)
		if !utilities || len(call.Args) != 2 || !ok || not.Op != token.NOT || !sameID211(unparen217(not.X), result) {
			return row, false
		}
		row.Operation = strings.TrimPrefix(symbol, storeRoleUtilities+"/")
	default:
		return row, false
	}
	row.File, row.Function = p.f.Path, fn.Name.Name
	row.StartLine = p.set.Position(asn.Pos()).Line
	row.RejectLine = p.set.Position(branch.Pos()).Line
	row.ReturnLine = p.set.Position(ret.Pos()).Line
	return row, true
}

func checkedFailureReturn(p parsed, fn *ast.FuncDecl, expr ast.Expr) bool {
	call, ok := unparen217(expr).(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return false
	}
	symbol := p.symbol(call.Fun)
	if symbol == storeRoleSDKPackage+".Error" && len(call.Args) == 1 {
		return responseType222(factFunction{&factUnit{p.f, p.tree, p.set, p.imports}, fn})
	}
	results := fn.Type.Results
	return symbol == "fmt.Errorf" && len(call.Args) > 0 && results != nil && results.NumFields() == 1 &&
		storeRoleBuiltin(results.List[0].Type, "error")
}
