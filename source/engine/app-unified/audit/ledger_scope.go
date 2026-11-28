package audit

import (
	"encoding/json"
	"go/ast"
	"go/token"
	"strings"
)

const ledgerCategoryCheck = "LEDGER_WRITE_WITHOUT_PACKAGE_VARIABLE_EVIDENCE"

// Index only calls whose result is returned directly or assigned to a local.
// A different receiver, a nested operation or a broader citation stays reviewable.
func indexLedgerWrites(s Snapshot, functions []sdkPathFunction194, files []*factUnit, scope *sourceVariableScope) {
	if len(scope.PackageVars) != 0 {
		return
	}
	ref := detectionSDKForSnapshot(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return
	}
	for _, u := range files {
		if u.imports["."] != "" || !unconditionalGoFile(u.file, u.fs.Position(u.tree.Name.Pos()).Offset) {
			return
		}
	}
	for _, fn := range functions {
		u := fn.unit
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			var expr ast.Expr
			switch stmt := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				if len(stmt.Results) != 1 {
					return true
				}
				expr = stmt.Results[0]
			case *ast.AssignStmt:
				if len(stmt.Rhs) != 1 || len(stmt.Lhs) != 1 || (stmt.Tok != token.DEFINE && stmt.Tok != token.ASSIGN) {
					return true
				}
				id, ok := stmt.Lhs[0].(*ast.Ident)
				if !ok || !localLedgerVar(id, fn.decl) {
					return true
				}
				expr = stmt.Rhs[0]
			default:
				return true
			}
			call, ok := expr.(*ast.CallExpr)
			if !ok || call.Ellipsis.IsValid() {
				return true
			}
			method := sdkCallName(call, u.imports)
			if !detectionWrite(method) || !strings.HasSuffix(ref.Methods[method], ") error") {
				return true
			}
			argc := detectionKeys(method)
			if strings.HasPrefix(method, "PutState") {
				argc++
			}
			if len(call.Args) != argc {
				return true
			}
			for _, arg := range call.Args {
				if !ledgerValueRead(arg, fn.decl) {
					return true
				}
			}
			if scope.ledgerWrites == nil {
				scope.ledgerWrites = make(map[Evidence]string)
			}
			scope.ledgerWrites[u.evidence(call)] = method
			scope.ledgerWrites[u.evidence(n)] = method
			return true
		})
	}
}

func localLedgerVar(id *ast.Ident, fn *ast.FuncDecl) bool {
	return id.Obj != nil && id.Obj.Kind == ast.Var && fn.Pos() <= id.Obj.Pos() && id.Obj.Pos() < fn.End()
}

func ledgerValueRead(expr ast.Expr, fn *ast.FuncDecl) bool {
	switch v := expr.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return localLedgerVar(v, fn) || (v.Obj != nil && v.Obj.Kind == ast.Con)
	case *ast.SelectorExpr:
		return ledgerValueRead(v.X, fn)
	}
	return false
}

func ledgerOnlyCitation(s Snapshot, finding Finding) string {
	if finding.Category != "CM-G03" || s.discoveryVariableScope == nil {
		return ""
	}
	return s.discoveryVariableScope.ledgerWrites[finding.Evidence]
}

// This instruction applies only to the unique-line citation protocol. It
// preserves the existing source and output limits even near the context cap.
func conciseDiscoveryEvidence(stage, prompt string, data interface{}, limit int) string {
	if stage != "discovery" || !strings.Contains(prompt, "exact unique full source line") {
		return prompt
	}
	const instruction = " Before emitting each finding, read the cited operation and its success and failure branches. State the specific condition still missing and its consequence. A call alone does not establish an unchecked result. Preserve every distinct supported finding. Copy just one exact source line, including indentation, for each citation; describe surrounding control flow in your own short words."
	encoded, err := json.Marshal(data)
	if err != nil || len(prompt)+len(encoded)+len(instruction) > limit {
		return prompt
	}
	return prompt + instruction
}
