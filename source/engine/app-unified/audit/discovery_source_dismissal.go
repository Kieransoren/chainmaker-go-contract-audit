package audit

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"regexp"
	"strings"
)

const (
	returnedWriteChecked = "DISCOVERY_WRITE_ERROR_ALREADY_CHECKED"
	ledgerNotPackageVar  = "DISCOVERY_LEDGER_WRITE_ONLY"
	policyTextRepeated   = "DISCOVERY_POLICY_TEXT_REPEATED"
)

type DiscoverySourceDismissal struct {
    LocalStoreMap *LocalStoreMapDismissal `json:"checked_local_storemap,omitempty"`
        GuardedAuthority *GuardedAuthorityDismissal `json:"checked_authority_guard,omitempty"`
	CallNumber   int          `json:"call_number"`
	DraftNumber  int          `json:"draft_number"`
	SourceDigest string       `json:"source_digest"`
	Check        string       `json:"check"`
	Draft        ModelFinding `json:"draft"`
	Anchor       Evidence     `json:"bound_source"`
	Guard        *Evidence    `json:"checked_error_guard,omitempty"`
}

var categoryOnlyPremise = regexp.MustCompile(`(?i)^(?:[a-z_][a-z0-9_]* is (?:a string|an empty string|a nonnegative integer))\.?$`)
var categoryOnlyAdvice = regexp.MustCompile(`(?i)^(?:validate [a-z_][a-z0-9_]* before writing to the ledger|add numeric bounds check for [a-z_][a-z0-9_]*)\.?$`)
var uncheckedWriteReason = regexp.MustCompile(`(?i)^(?:(?:the contract )?(?:ignores|does not check) the (?:returned |sdk )?error (?:from|of) (?:sdk\.Instance\.)?PutState\w*\.?|合约在调用 ` + "`?" + `sdk\.Instance\.PutState\w*` + "`?" + ` 时没有检查 SDK 操作的错误(?:，这可能导致状态写入失败而没有被正确处理)?[。.]?)$`)
var packageStateWords = regexp.MustCompile(`(?i)\b(?:package|global|in-memory|process[- ]local)\b|包级|全局|进程内|跨交易`)
var ordinaryLedgerWords = regexp.MustCompile(`(?i)\bledger (?:state|write)|\bpersistent storage\b|持久化存储|(?:直接)?修改(?:了)?(?:链码|链上|账本)状态`)
var distinctClaimWords = regexp.MustCompile(`(?i)\b(?:caller|authorization|permission|owner|signature|reentrancy|overflow|underflow|rollback)\b|调用方|调用者|权限|鉴权|归属|所有者|签名|重入|溢出|回滚`)

func checkedDiscoveryDismissals(s Snapshot, call QualityCall, number int, proveSentinel bool) []DiscoverySourceDismissal {
        return checkedDiscoveryDismissalsWithGuards(s, call, number, proveSentinel, false)
}

func checkedDiscoveryDismissalsWithGuards(s Snapshot, call QualityCall, number int, proveSentinel, proveGuard bool) []DiscoverySourceDismissal {
    return checkedDiscoveryDismissalsWithProofs(s, call, number, proveSentinel, proveGuard, false)
}

func checkedDiscoveryDismissalsWithProofs(s Snapshot, call QualityCall, number int,
    proveSentinel, proveGuard, proveStoreMap bool) []DiscoverySourceDismissal {
	if call.Stage != "discovery" || call.Error != "" || call.Usage.Provider != "ollama-local" {
		return nil
	}
	var out ModelOutput
	if json.Unmarshal([]byte(call.RawOutput), &out) != nil || len(out.Findings) > 20 {
		return nil
	}
	var rows []DiscoverySourceDismissal
	for i, raw := range out.Findings {
		if raw.Category != "CM-G03" && raw.Category != "CM-G04" && raw.Category != "CM-G05" &&
			(!proveGuard || raw.Category != "CM-G06") {
			continue
		}
        if proveSentinel {
            if anchor, ok := sourceErrorSentinel(s, raw); ok {
                corrected := raw
                corrected.Evidence = anchor
                if valid, _ := ValidateModel(s, ModelOutput{Findings: []ModelFinding{corrected}}); len(valid) == 1 {
                    rows = append(rows, DiscoverySourceDismissal{CallNumber: number, DraftNumber: i+1,
                        SourceDigest: s.Digest, Check: returnedSentinelOnly, Draft: raw, Anchor: anchor})
                    continue
                }
            }
        }
        var bound ModelFinding
        if call.EvidenceProtocol == numberedDiscoveryPolicy {
            var row *DiscoveryEvidenceBinding
            bound, row = bindNumberedDiscoveryEvidence(s, raw, i)
            if row == nil {
                continue
            }
        } else {
            bound, _ = bindDiscoveryEvidence(s, raw, i)
        }
		valid, _ := ValidateModel(s, ModelOutput{Findings: []ModelFinding{bound}})
		if len(valid) != 1 {
			continue
		}
		row := DiscoverySourceDismissal{CallNumber: number, DraftNumber: i + 1, SourceDigest: s.Digest, Draft: raw, Anchor: bound.Evidence}

        if proveStoreMap && call.EvidenceProtocol == numberedDiscoveryPolicy && raw.Category == "CM-G03" {
            if proof := localStoreMapDismissal(s, raw, bound.Evidence); proof != nil {
                row.Check, row.LocalStoreMap = localStoreMapErrorChecked, proof
                rows = append(rows, row)
                continue
            }
        }
        switch {
        case raw.Category == "CM-G06":
            if proof := guardedAuthorityDismissal(s, raw, valid[0]); proof != nil {
                row.Check, row.GuardedAuthority = declaredGuardAlreadyEnforced, proof
            }
		case raw.Category == "CM-G05" && repeatsNumericCategory(raw):
			row.Check = policyTextRepeated
		case raw.Category == "CM-G04" && uncheckedWriteReason.MatchString(strings.TrimSpace(raw.Reason)) &&
			!distinctClaimWords.MatchString(raw.Preconditions+"\n"+raw.Suggestion):
			row.Check, row.Guard = checkedWriteDismissal(s, bound.Evidence, false)
		case raw.Category == "CM-G03" && onlyOrdinaryLedgerClaim(raw):
			row.Check, row.Guard = checkedWriteDismissal(s, bound.Evidence, true)
		}
		if row.Check != "" {
			rows = append(rows, row)
		}
	}
	return rows
}

func repeatsNumericCategory(raw ModelFinding) bool {
	text := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw.Reason)), ".。")
	return (text == "numeric bounds are not caller authorization" || text == "cm-g05 only; numeric bounds are not caller authorization") &&
		categoryOnlyPremise.MatchString(strings.TrimSpace(raw.Preconditions)) && categoryOnlyAdvice.MatchString(strings.TrimSpace(raw.Suggestion))
}

func onlyOrdinaryLedgerClaim(raw ModelFinding) bool {
	switch strings.ToLower(strings.TrimSpace(raw.Preconditions)) {
	case "none", "no specific preconditions", "无", "无特定前提条件":
		comments := raw.Reason + "\n" + raw.Suggestion
		return ordinaryLedgerWords.MatchString(raw.Reason) &&
			!packageStateWords.MatchString(comments) && !distinctClaimWords.MatchString(comments)
	}
	return false
}

func checkedWriteDismissal(s Snapshot, anchor Evidence, packageClaim bool) (string, *Evidence) {
	functions, files, ok := sdkPathFunctions194(s)
	if !ok || len(files) == 0 {
		return "", nil
	}
	scope := inspectVariableScope(files)
	if scope == nil || packageClaim && len(scope.PackageVars) != 0 {
		return "", nil
	}
	ref := detectionSDKForSnapshot(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return "", nil
	}
	for _, u := range files {
		if u.imports["."] != "" || u.tree.Scope.Lookup("nil") != nil || u.tree.Scope.Lookup("error") != nil ||
			!unconditionalGoFile(u.file, u.fs.Position(u.tree.Package).Offset) || (packageClaim && ledgerInstanceEscapes(u)) {
			return "", nil
		}
	}
	for _, fn := range functions {
		if fn.unit.file.Path != anchor.File {
			continue
		}
		var prior ast.Stmt
		for _, stmt := range fn.decl.Body.List {
			guard, ok := stmt.(*ast.IfStmt)
			if ok {
				assignment := guard.Init
				if assignment == nil {
					assignment = prior
				}
				if evidence := guardedLedgerError(fn, ref, assignment, guard, anchor); evidence != nil {
					if packageClaim {
						return ledgerNotPackageVar, evidence
					}
					return returnedWriteChecked, evidence
				}
			}
			prior = stmt
		}
	}
	return "", nil
}

func ledgerInstanceEscapes(u *factUnit) bool {
	receivers := map[*ast.SelectorExpr]bool{}
	var instances []*ast.SelectorExpr
	ast.Inspect(u.tree, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch x := sel.X.(type) {
		case *ast.SelectorExpr:
			receivers[x] = true
		case *ast.Ident:
			if x.Obj == nil && u.imports[x.Name] == storeRoleSDKPackage && sel.Sel.Name == "Instance" {
				instances = append(instances, sel)
			}
		}
		return true
	})
	for _, instance := range instances {
		if !receivers[instance] {
			return true
		}
	}
	return false
}

func guardedLedgerError(fn sdkPathFunction194, ref SDKReference, assignment ast.Stmt, guard *ast.IfStmt, anchor Evidence) *Evidence {
	a, ok := assignment.(*ast.AssignStmt)
	if !ok || (a.Tok != token.DEFINE && a.Tok != token.ASSIGN) || len(a.Lhs) != 1 || len(a.Rhs) != 1 ||
		guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	result, ok := a.Lhs[0].(*ast.Ident)
	call, direct := a.Rhs[0].(*ast.CallExpr)
	if !ok || !direct || call.Ellipsis.IsValid() || !localLedgerVar(result, fn.decl) || result.Name == "_" ||
		!guardComparison(guard.Cond, result, nilLiteral) {
		return nil
	}
	method := sdkCallName(call, fn.unit.imports)
	if !detectionWrite(method) || !strings.HasSuffix(ref.Methods[method], ") error") ||
		!exactLedgerAnchor(fn.unit, guard, a, call, anchor) {
		return nil
	}
	argc := detectionKeys(method)
	if strings.HasPrefix(method, "PutState") {
		argc++
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if len(call.Args) != argc || !ok || !returnsCheckedLedgerError(ret, fn, result) {
		return nil
	}
	evidence := fn.unit.evidence(guard)
	return &evidence
}

func exactLedgerAnchor(u *factUnit, guard *ast.IfStmt, assignment *ast.AssignStmt, call *ast.CallExpr, anchor Evidence) bool {
	if u.evidence(call) == anchor || u.evidence(assignment) == anchor {
		return true
	}
	if guard.Init != assignment || anchor.StartLine != anchor.EndLine {
		return false
	}
	start := u.fs.Position(guard.Pos()).Offset
	end := u.fs.Position(guard.Body.Lbrace).Offset + 1
	return anchor.Start <= start && anchor.End >= end &&
		strings.TrimSpace(anchor.Quote) == string(u.file.Data[start:end])
}

func returnsCheckedLedgerError(ret *ast.ReturnStmt, fn sdkPathFunction194, result *ast.Ident) bool {
	if len(ret.Results) == 1 {
		if errorCall, ok := ret.Results[0].(*ast.CallExpr); ok && len(errorCall.Args) == 1 && !errorCall.Ellipsis.IsValid() {
			p := parsed{f: fn.unit.file, tree: fn.unit.tree, set: fn.unit.fs, imports: fn.unit.imports}
			str, ok := errorCall.Args[0].(*ast.CallExpr)
			if !ok || len(str.Args) != 0 || p.symbol(errorCall.Fun) != storeRoleSDKPackage+".Error" || !responseType222(fn.factFunction) {
				return false
			}
			sel, ok := str.Fun.(*ast.SelectorExpr)
			return ok && sel.Sel.Name == "Error" && sameID211(sel.X, result)
		}
	}
	results := fn.decl.Type.Results
	if len(ret.Results) == 0 || results == nil || results.NumFields() != len(ret.Results) {
		return false
	}
	last := results.List[len(results.List)-1]
	return len(last.Names) == 0 && storeRoleBuiltin(last.Type, "error") && sameID211(ret.Results[len(ret.Results)-1], result)
}

func validateDiscoveryDismissals(s Snapshot, r Report) error {
	q := r.Quality
	var expected []DiscoverySourceDismissal
	if r.Mode == "audit" && usesDiscoveryDismissals(r.RulesetVersion) && len(q.Packages) == 0 && len(q.DiscoveryPackets) == 0 {
		for i, call := range q.Calls {
			if call.PackageDirectory == "" {
				expected = append(expected, checkedDiscoveryDismissalsWithProofs(s, call, i+1, r.RulesetVersion == RuleVersion, guardedDismissalsRecorded(r), localStoreMapDismissalsRecorded(r))...)
			}
		}
	}
	if !reflect.DeepEqual(q.DiscoveryDismissals, expected) {
		return fmt.Errorf("DISCOVERY_SOURCE_DISMISSAL_INVALID")
	}
	return nil
}
