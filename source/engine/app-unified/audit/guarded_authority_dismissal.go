package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

const declaredGuardAlreadyEnforced = "DISCOVERY_DECLARED_GUARD_ALREADY_ENFORCED"

type GuardedAuthorityDismissal struct {
	Name            string   `json:"policy_guard"`
	SDKInterfaceSHA string   `json:"sdk_interface_sha256"`
	Call            Evidence `json:"guard_and_failure_return"`
	Identity        Evidence `json:"caller_identity"`
	ReadFailure     Evidence `json:"identity_read_failure"`
	Mismatch        Evidence `json:"deny_on_mismatch"`
}

// A signature-only draft can make a precise claim that the declared guard is
// absent. Other claims about the guard's strength or downstream routes still
// need implementation evidence and remain on the normal review path.
func guardedAuthorityDismissal(s Snapshot, draft ModelFinding, finding Finding) *GuardedAuthorityDismissal {
	method := authoritySignatureOnly(s, finding)
	guard := s.Policy.Protected[method]
	_, hasSeparateCallerPolicy := s.Policy.Callers[method]
	if method == "" || !token.IsIdentifier(guard) || draft.Evidence != finding.Evidence || hasSeparateCallerPolicy {
		return nil
	}
	if normalizedGuardClaim(draft.Reason) != fmt.Sprintf("The method %s does not check the caller's authorization before performing operations. The method should call %s to verify the caller's identity before proceeding with any operations.", method, guard) ||
		normalizedGuardClaim(draft.Suggestion) != fmt.Sprintf("Add a call to %s before performing any operations in the %s method.", guard, method) {
		return nil
	}
	ref := detectionSDKForSnapshot(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || ref.InterfaceSHA == "" || !sdkHasStringErrorHelper(ref) {
		return nil
	}
	functions, units, ok := sdkPathFunctions194(s)
	if !ok {
		return nil
	}
	for _, fn := range functions {
		u := fn.unit
		anchor := finding.Evidence
		if u.file.Path != anchor.File || fn.decl.Name.Name != method || anchor.Start < u.fs.Position(fn.decl.Pos()).Offset ||
			anchor.End > u.fs.Position(fn.decl.Body.Lbrace).Offset+1 || len(fn.decl.Body.List) == 0 {
			continue
		}
		if !responseType222(fn.factFunction) || !(&sdkPathBuilder194{fn: fn, functions: functions, units: units}).safePackage() {
			return nil
		}
		return verifyInitialDeclaredGuard(fn, functions, units, ref, guard, draft.Preconditions)
	}
	return nil
}

func normalizedGuardClaim(text string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(text, "`", "")), " ")
}

func guardedDismissalsRecorded(r Report) bool {
	if r.EngineDigest == EngineDigest() {
		return true
	}
	for _, row := range r.Quality.DiscoveryDismissals {
		if row.GuardedAuthority != nil {
			return true
		}
	}
	return false
}

func verifyInitialDeclaredGuard(fn sdkPathFunction194, functions []sdkPathFunction194, units []*factUnit, ref SDKReference,
	guard, premise string) *GuardedAuthorityDismissal {
	var files []parsed
	var caller *parsed
	var checker *sdkPathFunction194
	for i := range functions {
		f := &functions[i]
		if samePathPackage194(fn, *f) && f.receiver == "" && f.decl.Name.Name == guard {
			if checker != nil {
				return nil
			}
			checker = f
		}
	}
	if checker == nil {
		return nil
	}
	for _, u := range units {
		if !samePathPackage194(fn, sdkPathFunction194{factFunction: factFunction{unit: u}}) {
			continue
		}
		if u.imports["."] != "" || !unconditionalGoFile(u.file, u.fs.Position(u.tree.Package).Offset) || ledgerInstanceEscapes(u) {
			return nil
		}
		files = append(files, parsed{f: u.file, tree: u.tree, set: u.fs, imports: u.imports})
	}
	indexRules(files)
	for i := range files {
		if files[i].tree == fn.unit.tree {
			caller = &files[i]
			break
		}
	}
	stmt := fn.decl.Body.List[0]
	if caller == nil || !guardStatement(*caller, fn.decl, stmt, guard) {
		return nil
	}
	condition := stmt.(*ast.IfStmt)
	assignment := condition.Init.(*ast.AssignStmt)
	call := assignment.Rhs[0].(*ast.CallExpr)
	identifier, ok := call.Fun.(*ast.Ident)
	if !ok || identifier.Name != guard || call.Ellipsis.IsValid() {
		return nil
	}
	result := assignment.Lhs[0].(*ast.Ident)
	ret := condition.Body.List[0].(*ast.ReturnStmt)
	if !returnsCheckedLedgerError(ret, fn, result) {
		return nil
	}
	proof := literalCallerGuard(*checker, ref, premise, fn.decl.Name.Name)
	if proof == nil {
		return nil
	}
	proof.Name = guard
	proof.Call = fn.unit.evidence(stmt)
	return proof
}

func literalCallerGuard(fn sdkPathFunction194, ref SDKReference, premise, method string) *GuardedAuthorityDismissal {
	decl, u := fn.decl, fn.unit
	if decl.Type.TypeParams != nil || decl.Type.Params.NumFields() != 0 || decl.Type.Results == nil ||
		len(decl.Type.Results.List) != 1 || len(decl.Type.Results.List[0].Names) != 0 ||
		!storeRoleBuiltin(decl.Type.Results.List[0].Type, "error") || len(decl.Body.List) != 4 {
		return nil
	}
	steps := decl.Body.List
	assignment, ok := steps[0].(*ast.AssignStmt)
	if !ok || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 || len(assignment.Rhs) != 1 {
		return nil
	}
	principal, principalOK := assignment.Lhs[0].(*ast.Ident)
	fault, faultOK := assignment.Lhs[1].(*ast.Ident)
	call, callOK := assignment.Rhs[0].(*ast.CallExpr)
	if !principalOK || !faultOK || !callOK || principal.Obj == nil || fault.Obj == nil || len(call.Args) != 0 {
		return nil
	}
	identity := sdkCallName(call, u.imports)
	if detectionIdentityScope(identity) == "" || ref.Methods[identity] != identity+"() (string, error)" {
		return nil
	}
	readFailure, readOK := steps[1].(*ast.IfStmt)
	mismatch, mismatchOK := steps[2].(*ast.IfStmt)
	passed, passOK := steps[3].(*ast.ReturnStmt)
	p := parsed{f: u.file, tree: u.tree, set: u.fs, imports: u.imports}
	if !readOK || !mismatchOK || !passOK || !guardReturnsReadError(readFailure, fault, p) ||
		len(passed.Results) != 1 || !nilLiteral(passed.Results[0]) || mismatch.Init != nil ||
		mismatch.Else != nil || len(mismatch.Body.List) != 1 {
		return nil
	}
	ret, retOK := mismatch.Body.List[0].(*ast.ReturnStmt)
	var subject string
	if !retOK || !guardReturnsConcreteError(ret, p) || !guardComparison(mismatch.Cond, principal, func(expr ast.Expr) bool {
		var known bool
		subject, known = literalString(expr)
		return known && subject != ""
	}) {
		return nil
	}
	if normalizedGuardClaim(premise) != fmt.Sprintf("The caller must be '%s' to invoke the %s method.", subject, method) {
		return nil
	}
	return &GuardedAuthorityDismissal{SDKInterfaceSHA: ref.InterfaceSHA, Identity: u.evidence(call),
		ReadFailure: u.evidence(readFailure), Mismatch: u.evidence(mismatch)}
}
