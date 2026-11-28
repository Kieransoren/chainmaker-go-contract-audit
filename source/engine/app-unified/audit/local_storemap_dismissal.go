package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const localStoreMapErrorChecked = "DISCOVERY_LOCAL_STOREMAP_ERROR_CHECKED"

type LocalStoreMapDismissal struct {
	SDKSourceSHA       string   `json:"sdk_storemap_source_sha256"`
	SDKModuleSum       string   `json:"sdk_module_sum"`
	LocalConstructor   Evidence `json:"local_constructor"`
	ConstructorFailure Evidence `json:"constructor_failure_return"`
	WriteFailure       Evidence `json:"write_failure_return"`
}

// Match the specific claim about the cited write. A package-state or access
// control claim with a different basis continues through candidate review.
var localStoreMapClaim = regexp.MustCompile(`^The ([A-Za-z_][A-Za-z0-9_]*) method writes to the ([A-Za-z_][A-Za-z0-9_]*) store map using the Set method without checking if the operation was successful\.(?: This could lead to data corruption if the write operation fails\.)?$`)

func localStoreMapDismissalsRecorded(r Report) bool {
	if r.EngineDigest == EngineDigest() {
		return true
	}
	for _, row := range r.Quality.DiscoveryDismissals {
		if row.LocalStoreMap != nil {
			return true
		}
	}
	return false
}

func localStoreMapDismissal(s Snapshot, draft ModelFinding, anchor Evidence) *LocalStoreMapDismissal {
	claim := localStoreMapClaim.FindStringSubmatch(normalizedGuardClaim(draft.Reason))
	if len(claim) != 3 || normalizedGuardClaim(draft.Preconditions) != fmt.Sprintf("The %s method writes to the %s store map without checking if the write operation was successful.", claim[1], claim[2]) ||
		normalizedGuardClaim(draft.Suggestion) != fmt.Sprintf("Check the success of the Set operation before proceeding with the rest of the %s method.", claim[1]) {
		return nil
	}
	ref := detectionSDKForSnapshot(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || ref.DeclaredVersion != "v2.3.2" ||
		Hash(storeMapSDK232) != storeRoleSDKSourceSHA || !storeRolePinnedModule(s, storeRoleSDK, "v2.3.2", storeRoleSDKSum) {
		return nil
	}
	functions, units, ok := sdkPathFunctions194(s)
	if !ok {
		return nil
	}
	for _, fn := range functions {
		if fn.unit.file.Path != anchor.File || anchor.Start < fn.unit.fs.Position(fn.decl.Body.Pos()).Offset ||
			anchor.End > fn.unit.fs.Position(fn.decl.Body.End()).Offset {
			continue
		}
		samePackage := []parsed{}
		for _, u := range units {
			if samePathPackage194(fn, sdkPathFunction194{factFunction: factFunction{unit: u}}) {
				samePackage = append(samePackage, parsed{f: u.file, tree: u.tree, set: u.fs, imports: u.imports})
			}
		}
		if !storeRolePackageStable(samePackage) || !(&sdkPathBuilder194{fn: fn, functions: functions, units: units}).safePackage() {
			return nil
		}
		return checkedLocalStoreMapWrite(fn, anchor, claim[2])
	}
	return nil
}

func checkedLocalStoreMapWrite(fn sdkPathFunction194, anchor Evidence, name string) *LocalStoreMapDismissal {
	body := fn.decl.Body.List
	unit := fn.unit
	for i := 0; i+1 < len(body); i++ {
		assign, ok := body[i].(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		at := unit.evidence(assign)
		if anchor.Start > at.Start || anchor.End < at.End || strings.TrimSpace(anchor.Quote) != at.Quote {
			continue
		}
		result, isID := assign.Lhs[0].(*ast.Ident)
		call, isCall := assign.Rhs[0].(*ast.CallExpr)
		if !isID || !isCall || !localLedgerVar(result, fn.decl) || call.Ellipsis.IsValid() || len(call.Args) != 2 {
			return nil
		}
		selector, isSelector := call.Fun.(*ast.SelectorExpr)
		if !isSelector || selector.Sel.Name != "Set" {
			return nil
		}
		receiver, isReceiver := selector.X.(*ast.Ident)
		if !isReceiver || receiver.Name != name || !localLedgerVar(receiver, fn.decl) ||
			!storeMapBindingsStable(fn.decl, receiver, result) || !storeMapErrorReturn(body[i+1], result, fn) {
			return nil
		}
		for j := 0; j+1 < i; j++ {
			if validStoreMapConstructor(body[j], body[j+1], fn, receiver) {
				return &LocalStoreMapDismissal{SDKSourceSHA: storeRoleSDKSourceSHA, SDKModuleSum: storeRoleSDKSum,
					LocalConstructor: unit.evidence(body[j]), ConstructorFailure: unit.evidence(body[j+1]),
					WriteFailure: unit.evidence(body[i+1])}
			}
		}
	}
	return nil
}

func validStoreMapConstructor(stmt, failure ast.Stmt, fn sdkPathFunction194, receiver *ast.Ident) bool {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || assign != receiver.Obj.Decl || assign.Tok != token.DEFINE || len(assign.Lhs) != 2 || len(assign.Rhs) != 1 ||
		!sameID211(assign.Lhs[0], receiver) {
		return false
	}
	errID, isID := assign.Lhs[1].(*ast.Ident)
	call, isCall := assign.Rhs[0].(*ast.CallExpr)
	return isID && isCall && localLedgerVar(errID, fn.decl) && len(call.Args) == 3 &&
		!call.Ellipsis.IsValid() && packageCall211(call, fn.unit, storeRoleSDKPackage, "NewStoreMap") &&
		storeMapErrorReturn(failure, errID, fn)
}

func storeMapErrorReturn(stmt ast.Stmt, result *ast.Ident, fn sdkPathFunction194) bool {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 ||
		!guardComparison(guard.Cond, result, nilLiteral) {
		return false
	}
	ret, isReturn := guard.Body.List[0].(*ast.ReturnStmt)
	if !isReturn {
		return false
	}
	if returnsCheckedLedgerError(ret, fn, result) {
		return true
	}
	results := fn.decl.Type.Results
	if len(ret.Results) != 1 || results == nil || len(results.List) != 1 || len(results.List[0].Names) != 0 ||
		!storeRoleBuiltin(results.List[0].Type, "error") {
		return false
	}
	// The pure, imported standard-library wrapper still immediately returns a
	// non-nil error on this branch. Local lookalikes cannot satisfy this check.
	call, ok := ret.Results[0].(*ast.CallExpr)
	return ok && len(call.Args) > 0 && !call.Ellipsis.IsValid() && packageCall211(call, fn.unit, "fmt", "Errorf")
}

func storeMapBindingsStable(decl *ast.FuncDecl, receiver, result *ast.Ident) bool {
	stable := true
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if sameID211(lhs, receiver) && x != receiver.Obj.Decl {
					stable = false
				}
			}
		case *ast.RangeStmt:
			stable = stable && !sameID211(x.Key, receiver) && !sameID211(x.Value, receiver)
		case *ast.UnaryExpr:
			if x.Op == token.AND && (sameID211(x.X, receiver) || sameID211(x.X, result)) {
				stable = false
			}
		case *ast.FuncLit:
			ast.Inspect(x.Body, func(child ast.Node) bool {
				if id, ok := child.(*ast.Ident); ok && (sameID211(id, receiver) || sameID211(id, result)) {
					stable = false
				}
				return stable
			})
		}
		return stable
	})
	return stable
}
