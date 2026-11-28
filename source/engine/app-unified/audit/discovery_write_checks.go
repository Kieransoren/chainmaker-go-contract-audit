package audit

import (
	"go/ast"
	"go/token"
	"path"
	"strings"
)

type discoveryWriteCheck struct {
	Method      string   `json:"method"`
	Write       Evidence `json:"write"`
	Reject      Evidence `json:"non_nil_error_return"`
	nestedCalls bool
}

const discoveryWriteCheckScope = "Host-computed source control flow. Each listed write is followed by a check of the returned error and a return of sdk.Error when non-nil. This check already exists. The evidence covers only the listed operation and branch."

func addDiscoveryWriteChecks(source Snapshot, input map[string]interface{}) {
	checks := source.checkedSDKWrites
	if checks == nil {
		fresh := discoveryWriteChecks(source)
		checks = &fresh
	}
	if len(*checks) != 0 {
		input["checked_sdk_write_scope"] = discoveryWriteCheckScope
		input["checked_sdk_writes"] = *checks
	}
}

// Bind only a single SDK error assignment directly tested by its adjacent
// rejecting branch or the branch's own initializer. Sibling effects remain open.
func discoveryWriteChecks(s Snapshot) []discoveryWriteCheck {
	functions, files, ok := sdkPathFunctions194(s)
	if !ok {
		return nil
	}
	return collectDiscoveryWriteChecks(s, functions, files)
}

func collectDiscoveryWriteChecks(s Snapshot, functions []sdkPathFunction194, files []*factUnit) []discoveryWriteCheck {
	ref := detectionSDKForSnapshot(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	packageKey := func(u *factUnit) string { return path.Join(path.Dir(u.file.Path), u.tree.Name.Name) }
	ambiguous := map[string]bool{}
	for _, u := range files {
		if u.tree.Scope.Objects["nil"] != nil || u.imports["."] != "" {
			ambiguous[packageKey(u)] = true
		}
	}
	var out []discoveryWriteCheck
	for _, fn := range functions {
		u := fn.unit
		if ambiguous[packageKey(u)] || !unconditionalGoFile(u.file, u.fs.Position(fn.decl.Pos()).Offset) {
			continue
		}
		var assignment *ast.AssignStmt
		for _, stmt := range fn.decl.Body.List {
			if guard, ok := stmt.(*ast.IfStmt); ok {
				if guard.Init != nil {
					assignment, _ = guard.Init.(*ast.AssignStmt)
				}
				if method, call := bindDiscoveryWriteCheck(fn, ref, assignment, guard); call != nil {
					row := discoveryWriteCheck{Method: method, Write: u.evidence(call), Reject: u.evidence(guard)}
					for _, arg := range call.Args {
						ast.Inspect(arg, func(n ast.Node) bool {
							if _, nested := n.(*ast.CallExpr); nested {
								row.nestedCalls = true
							}
							return !row.nestedCalls
						})
					}
					out = append(out, row)
				}
			}
			assignment, _ = stmt.(*ast.AssignStmt)
		}
	}
	return out
}

func bindDiscoveryWriteCheck(fn sdkPathFunction194, ref SDKReference, assignment *ast.AssignStmt, guard *ast.IfStmt) (string, *ast.CallExpr) {
	if assignment == nil || (assignment.Tok != token.ASSIGN && assignment.Tok != token.DEFINE) || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
		return "", nil
	}
	errID, ok := assignment.Lhs[0].(*ast.Ident)
	if !ok || errID.Name == "_" || errID.Obj == nil || errID.Obj.Kind != ast.Var || errID.Obj.Pos() < fn.decl.Pos() || errID.Obj.Pos() >= fn.decl.End() {
		return "", nil
	}
	call, ok := assignment.Rhs[0].(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return "", nil
	}
	method := sdkCallName(call, fn.unit.imports)
	if !detectionWrite(method) || !strings.HasSuffix(ref.Methods[method], ") error") || !errorReject(guard, errID, fn.unit.imports) {
		return "", nil
	}
	argumentCount := detectionKeys(method)
	if strings.HasPrefix(method, "PutState") {
		argumentCount++
	}
	response := guard.Body.List[0].(*ast.ReturnStmt).Results[0].(*ast.CallExpr)
	if len(call.Args) != argumentCount || len(response.Args) != 1 || response.Ellipsis.IsValid() {
		return "", nil
	}
	return method, call
}
