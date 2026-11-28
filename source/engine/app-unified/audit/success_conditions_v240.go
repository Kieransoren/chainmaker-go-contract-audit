package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strings"
)

const SuccessConditionPolicy240 = "source-necessary-success-conditions/1.0"

type SuccessConditionBinding240 struct {
	Actor                string                 `json:"actor"`
	Policy               string                 `json:"policy"`
	SourceDigest         string                 `json:"source_digest"`
	BusinessPolicyDigest string                 `json:"business_policy_digest"`
	SDKStatus            string                 `json:"sdk_reference_status"`
	ID                   string                 `json:"binding_id"`
	FindingEvidence      Evidence               `json:"finding_evidence"`
	Dependency           SourceSDKDependency216 `json:"source_dependency"`
	ModelText            string                 `json:"original_model_preconditions"`
	Text                 string                 `json:"rendered_preconditions"`
	Scope                string                 `json:"scope"`
}

// Prefixes may reject with canonical SDK Error, but cannot return an earlier
// Success or an arbitrary Response that bypasses the delegated write guard.
func errorOnlyPrefix240(f factFunction) bool {
	if !responseType222(f) || !pathBody222(f) || len(f.decl.Body.List) == 0 {
		return false
	}
	valid := true
	for _, path := range f.unit.imports {
		if path == "unsafe" || path == "reflect" {
			return false
		}
	}
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.UnaryExpr); ok && a.Op == token.AND {
			valid = false
		}
		return valid
	})
	if !valid {
		return false
	}
	for _, stmt := range f.decl.Body.List[:len(f.decl.Body.List)-1] {
		ast.Inspect(stmt, func(n ast.Node) bool {
			if r, ok := n.(*ast.ReturnStmt); ok {
				if len(r.Results) != 1 {
					valid = false
					return false
				}
				c, ok := r.Results[0].(*ast.CallExpr)
				if !ok || !packageCall211(c, f.unit, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error") {
					valid = false
					return false
				}
			}
			return valid
		})
	}
	return valid
}

func forwardingWrite240(x *sdkPathIndex222, caller factFunction, call *ast.CallExpr, ref SDKReference) (factFunction, *ast.CallExpr, bool) {
	helper, ok := x.callee(call, caller.unit)
	if !ok || helper.decl.Recv != nil || helper.decl.Type.Results == nil || helper.decl.Type.Results.NumFields() != 1 || !pathBody222(helper) || len(helper.decl.Body.List) != 1 {
		return factFunction{}, nil, false
	}
	result := helper.decl.Type.Results.List[0]
	t, ok := result.Type.(*ast.Ident)
	if !ok || t.Name != "error" || t.Obj != nil || len(result.Names) != 0 {
		return factFunction{}, nil, false
	}
	ret, ok := helper.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return factFunction{}, nil, false
	}
	sdk, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || sdk.Ellipsis.IsValid() {
		return factFunction{}, nil, false
	}
	method := sdkCallName(sdk, helper.unit.imports)
	arity := 3
	if method == "PutStateFromKey" {
		arity = 2
	}
	if method != "PutState" && method != "PutStateByte" && method != "PutStateFromKey" || len(sdk.Args) != arity || ref.Methods[method] == "" {
		return factFunction{}, nil, false
	}
	return helper, sdk, true
}

func localForwardedSuccess240(x *sdkPathIndex222, f factFunction, ref SDKReference) (SourceSDKDependency216, bool) {
	if !errorOnlyPrefix240(f) {
		return SourceSDKDependency216{}, false
	}
	list := f.decl.Body.List
	success := list[len(list)-1]
	if _, ok := successCall218(success, f.unit); !ok {
		return SourceSDKDependency216{}, false
	}
	var found *SourceSDKDependency216
	for i, stmt := range list[:len(list)-1] {
		var assign *ast.AssignStmt
		var guard *ast.IfStmt
		if g, ok := stmt.(*ast.IfStmt); ok {
			guard = g
			assign, _ = g.Init.(*ast.AssignStmt)
		} else {
			assign, _ = stmt.(*ast.AssignStmt)
			if i+1 < len(list) {
				guard, _ = list[i+1].(*ast.IfStmt)
				if guard != nil && guard.Init != nil {
					guard = nil
				}
			}
		}
		if assign == nil || guard == nil || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || assign.Tok != token.DEFINE && assign.Tok != token.ASSIGN {
			continue
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || id.Obj == nil || id.Name == "_" {
			continue
		}
		decl, ok := id.Obj.Decl.(ast.Node)
		if !ok || decl.Pos() < f.decl.Body.Pos() || decl.End() > f.decl.Body.End() || !errorReject(guard, id, f.unit.imports) {
			continue
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() {
			continue
		}
		helper, sdk, ok := forwardingWrite240(x, f, call, ref)
		if !ok {
			continue
		}
		method := sdkCallName(sdk, helper.unit.imports)
		if !x.uniqueMethod(f, method) {
			continue
		}
		if found != nil {
			return SourceSDKDependency216{}, false
		}
		d := SourceSDKDependency216{Actor: "HOST_NECESSARY_SUCCESS_CONDITION_VERIFIER", Policy: SuccessConditionPolicy240, SourceDigest: x.digest, SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, Helper: helper.decl.Name.Name, Caller: f.decl.Name.Name, SDKMethod: method, HelperEvidence: helper.unit.evidence(helper.decl), CallerEvidence: f.unit.evidence(f.decl), WriteEvidence: helper.unit.evidence(sdk), ErrorGuard: f.unit.evidence(guard), Success: f.unit.evidence(success)}
		d.Path222 = &SDKSuccessPath222{Policy: SuccessConditionPolicy240, SourceDigest: x.digest, ResponseFunctions: []Evidence{d.CallerEvidence}, CallEdges: []Evidence{f.unit.evidence(call)}}
		for a, p := range helper.unit.imports {
			if p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				d.SDKAliases = append(d.SDKAliases, a)
			}
		}
		sort.Strings(d.SDKAliases)
		found = &d
	}
	if found == nil {
		return SourceSDKDependency216{}, false
	}
	return *found, true
}

func successDependency240(s Snapshot, f Finding) *SourceSDKDependency216 {
	if !s.successConditions240 || !s.sdkPaths222 || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	switch f.Category {
	case "CM-G01", "CM-G02", "CM-G03", "CM-G05", "CM-G06":
	default:
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return nil
	}
	x := s.sdkPathIndex222
	if x == nil || x.digest != s.Digest {
		return nil
	}
	var owner *factFunction
	for i, fn := range x.functions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			if owner != nil {
				return nil
			}
			copy := x.functions[i]
			owner = &copy
		}
	}
	if owner == nil || !responseType222(*owner) {
		return nil
	}
	current := *owner
	seen := map[*ast.FuncDecl]bool{}
	route := []Evidence{}
	edges := []Evidence{}
	for depth := 0; depth < 8; depth++ {
		if seen[current.decl] || !errorOnlyPrefix240(current) {
			return nil
		}
		seen[current.decl] = true
		route = append(route, current.unit.evidence(current.decl))
		var d SourceSDKDependency216
		found := false
		if call, guard, success, ok := localSDKGuard222(current); ok {
			method := sdkCallName(call, current.unit.imports)
			if ref.Methods[method] == "" || !x.uniqueMethod(*owner, method) {
				return nil
			}
			d = SourceSDKDependency216{Actor: "HOST_NECESSARY_SUCCESS_CONDITION_VERIFIER", Policy: SuccessConditionPolicy240, SourceDigest: s.Digest, SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, Helper: owner.decl.Name.Name, Caller: current.decl.Name.Name, SDKMethod: method, HelperEvidence: owner.unit.evidence(owner.decl), CallerEvidence: current.unit.evidence(current.decl), WriteEvidence: current.unit.evidence(call), ErrorGuard: current.unit.evidence(guard), Success: current.unit.evidence(success)}
			for a, p := range current.unit.imports {
				if p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
					d.SDKAliases = append(d.SDKAliases, a)
				}
			}
			sort.Strings(d.SDKAliases)
			found = true
		} else if v, ok := localForwardedSuccess240(x, current, ref); ok {
			d = v
			found = true
		}
		if found {
			if d.Path222 != nil {
				edges = append(edges, d.Path222.CallEdges...)
			}
			d.Path222 = &SDKSuccessPath222{Policy: SuccessConditionPolicy240, SourceDigest: s.Digest, Owner: owner.unit.evidence(owner.decl), ResponseFunctions: route, CallEdges: edges, Scope: "Necessary nil-error condition on a unique terminal source Success, allowing only SDK Error prefix returns and direct ordinary Response delegation. Prefix/argument completion assumed; not complete path, reachability, helper purity, SDK outcomes, ledger application/commit/rollback, concurrency or advice approval."}
			d.Scope = d.Path222.Scope
			d.Required = "The shown SDK write returns error==nil to pass its caller error guard and reach this terminal source Success."
			evidence := []Evidence{f.Evidence, d.HelperEvidence, d.CallerEvidence, d.WriteEvidence, d.ErrorGuard, d.Success}
			evidence = append(evidence, route...)
			evidence = append(evidence, edges...)
			for _, e := range evidence {
				if ValidateEvidence(s, e) != nil {
					return nil
				}
			}
			d.ID = "sd_" + Hash(JSON(d))[:32]
			return &d
		}
		tail := current.decl.Body.List[len(current.decl.Body.List)-1]
		ret, ok := tail.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			return nil
		}
		call, ok := ret.Results[0].(*ast.CallExpr)
		if !ok {
			return nil
		}
		next, ok := x.callee(call, current.unit)
		if !ok || !responseType222(next) {
			return nil
		}
		edges = append(edges, current.unit.evidence(call))
		current = next
	}
	return nil
}

func sourceSuccessBinding240(s Snapshot, f Finding) *SuccessConditionBinding240 {
	if strings.TrimSpace(f.Preconditions) == "" || len(f.Preconditions) > 6000 {
		return nil
	}
	d := successDependency240(s, f)
	if d == nil {
		return nil
	}
	positive, denied := sourceSDKSuccessSpecified216(f.Preconditions, *d)
	if positive || denied {
		return nil
	} // Never erase an explicit denial or contradiction.
	b := &SuccessConditionBinding240{Actor: "HOST_SOURCE_VERIFIER", Policy: SuccessConditionPolicy240, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), SDKStatus: d.SDKStatus, FindingEvidence: f.Evidence, Dependency: *d, ModelText: f.Preconditions, Scope: "Appended necessary source Success condition only; original model preconditions remain unapproved. No complete condition, observed SDK result, ledger effect or advice certification."}
	b.ID = "sc_" + Hash(JSON(b))[:32]
	b.Text = "模型原前提（仍需复核）：" + f.Preconditions + "\n" + fmt.Sprintf("程序补充（%s，%s）：仅当解释断言此处源码Success响应时，%s返回error == nil（调用位置%s:%d）是到达该Success（%s:%d）的必要条件；其余路径与调用正常返回仍为假设。SDK参考状态：%s。这不是完整成功条件，不要求独立的写入前身份顺序问题必须生成Success才成立；未运行上传源码，不证明实际SDK结果、落账、提交、回滚、并发或建议正确性。", b.Policy, b.ID, d.SDKMethod, d.WriteEvidence.File, d.WriteEvidence.StartLine, d.Success.File, d.Success.StartLine, d.SDKStatus)
	return b
}

func successConditionFailures240(s Snapshot, f Finding) []RepairFieldFailure {
	d := successDependency240(s, f)
	if d == nil {
		return nil
	}
	_, denied := sourceSDKSuccessSpecified216(f.Preconditions, *d)
	if denied {
		return []RepairFieldFailure{{"preconditions", "SOURCE_SUCCESS_SDK_CONDITION_DENIED240", f.Preconditions}}
	}
	return nil
}

func successConditionHint240(s Snapshot, f Finding) map[string]string {
	b := sourceSuccessBinding240(s, f)
	if b == nil {
		return nil
	}
	return map[string]string{"actor": b.Actor, "binding_id": b.ID, "source_digest": b.SourceDigest, "sdk_method": b.Dependency.SDKMethod, "sdk_reference_status": b.SDKStatus, "required_outcome": "returned error == nil for the shown terminal source Success only", "scope": "Host appends this necessary condition after validating the source path; original model text remains unverified. This is not ledger application/commit or complete Success conditions."}
}

// Missing/false numeric claims need their own correction route. They must not
// rely on an unrelated missing SDK precondition to trigger the single repair.
func sourceCorrectionFeedback240(s Snapshot, check string) (string, bool) {
	if !s.successConditions240 {
		return "", false
	}
	if s.effectiveConditions241 && check == "SOURCE_IDENTITY_ORIGINAL_REPLACEMENT_NOT_EQUIVALENT241" {
		return "Correct the actual indicated field AND reviewer basis using host_original_identity_roles241. The original source rejection and synthetic replacement are separate roles; successful SDK identity reads give a concrete four-class countermodel to their claimed equivalence. For the shown original two-mismatch AND, the De Morgan form is negated matching OR; the stricter two-mismatch OR is negated matching AND. Keep full source literals and existing identity/write errors. Do not confuse rejecting with allowing, infer policy intent, claim whole-prose approval or a tested patch. The existing one-correction limit remains.", true
	}
	if check == "SOURCE_SUCCESS_SDK_CONDITION_DENIED240" {
		return "The actual preconditions explicitly deny a source-proved necessary SDK nil-error condition. Correct the preconditions using source_success_condition240; keep actual SDK outcomes, state application, commit, all original model claims and patch verification unproved.", true
	}
	if !s.sourceContracts233 {
		return "", false
	}
	if strings.HasPrefix(check, "REQUIRED_SOURCE_CLAIM_MISSING:") {
		id := strings.TrimPrefix(check, "REQUIRED_SOURCE_CLAIM_MISSING:")
		for _, n := range factsFor(s).Numeric {
			if n.ID == id {
				return "A required source numeric fact is missing. Use ONLY this candidate's numeric_claim_contracts233 and required_claim_facts. Supply a source-verified disjoint claim variant, or unresolved. Never borrow another candidate's fact, add fields to safe_narrowing_range, fabricate numeric evidence, or treat arithmetic as SDK/ledger/whole-finding approval. The existing one-correction budget and strict verifier remain mandatory.", true
			}
		}
	}
	if check == "VALUE_CHANGE_CLAIM_NOT_ESTABLISHED" && len(factsFor(s).Numeric) > 0 {
		return "The claimed source conversion value change is not established. Read this candidate's source interval proof and numeric_claim_contracts233. Recompute the actual allowed input/conversion/guard result, or withdraw only with an applicable exact safe-range proof; otherwise unresolved. Do not mix claim variants, repair source facts or infer whole-program safety. The strict verifier remains authoritative.", true
	}
	return "", false
}
