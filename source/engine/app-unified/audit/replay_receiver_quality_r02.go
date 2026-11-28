package audit

import (
	"go/ast"
	"go/parser"
)

// A repair plan is a source-bound proposal,not an executed or approved patch.
type ReceiverRepairPlanR02 struct {
	ProofID          string `json:"source_proof_id"`
	Namespace        string `json:"marker_namespace"`
	ReadKey          string `json:"read_key_expression"`
	WriteKey         string `json:"write_key_expression"`
	Marker           string `json:"marker_value_expression"`
	PreserveErrors   bool   `json:"preserve_sdk_error_checks"`
	PreserveGuards   bool   `json:"preserve_original_input_guards"`
	PreserveBusiness bool   `json:"preserve_business_write_and_payload_return"`
	PreserveDomain   bool   `json:"preserve_accepted_input_domain"`
}

func receiverBusinessCheckR02(s Snapshot, base BusinessCheck) (*BusinessCheck, bool) {
	if !s.replayHelpersR04 {
		return nil, false
	}
	p := analyzeReceiverReplayR01(s, base.Function)
	if p == nil {
		return nil, false
	}
	c := BusinessCheck{ToolVersion: receiverReplayVersionR01, ID: "b_" + Hash([]byte(receiverReplayVersionR01 + "/" + s.Digest + "/replay/" + base.Function))[:32], Kind: "BIZ-R01", Function: base.Function, Requirement: p.Requirement, SourceStatus: p.SourceStatus, Status: "SOURCE_ONLY", Scope: p.Scope, Observations: append([]Evidence{}, p.Evidence...), Checks: []string{}, ReceiverR02: p}
	root := p.Evidence[1]
	c.Evidence = &root
	if p.Counterexample != nil {
		marker := p.MarkerWrite
		if p.ReadKey != p.Identifier || p.WriteKey != p.Identifier {
			c.Causes = append(c.Causes, replayCause(s, c, "REPLAY_IDENTIFIER_KEY_MISMATCH", "显式逻辑标识与标记读写键未一致绑定；所附两次调用反例满足实际输入守卫，且只在SDK返回nil及一致选定应用视图假设下到达源码Success，不证明真实提交或任意输入重复成功。", "ALIGN_MARKER_KEYS_WITH_DECLARED_IDENTIFIER", &marker))
		}
		if p.Counterexample.FirstMarker == "" {
			code := emptyMarkerInputCause226
			if p.Marker.Kind == "literal" {
				code = "EMPTY_MARKER_WRITE"
			}
			c.Causes = append(c.Causes, replayCause(s, c, code, "所附非空标识及允许载荷通过原守卫，拟写空标记后到达条件源码Success，未建立策略的非空标记；不是空标识绕过，也不证明实际SDK应用。", "WRITE_NONEMPTY_MARKER", &marker))
		}
	}
	c.Origin237 = replayOrigin237(s, c)
	c.ConditionsR03 = receiverConditionContractR03(p)
	return &c, true
}
func receiverBusinessCanonicalR02(s Snapshot, c BusinessCheck) bool {
	if c.ReceiverR02 == nil {
		if c.ConditionsR03 != nil {
			return false
		}
		if c.ToolVersion == receiverReplayVersionR01 {
			return false
		}
		// A current supported receiver cannot be relabelled as a legacy check to
		// bypass the required host proof during recovery or report revalidation.
		if s.replayHelpersR04 && analyzeReceiverReplayR01(s, c.Function) != nil {
			return false
		}
		return true
	}
	if c.ToolVersion != receiverReplayVersionR01 {
		return false
	}
	actual, ok := receiverBusinessCheckR02(s, BusinessCheck{Function: c.Function})
	if !ok {
		return false
	}
	// Mutable model proposals/status/diagnostics are deliberately outside the source proof.
	return c.ID == actual.ID && c.Kind == actual.Kind && c.Function == actual.Function && c.Requirement == actual.Requirement && c.SourceStatus == actual.SourceStatus && c.Scope == actual.Scope && string(JSON(c.Evidence)) == string(JSON(actual.Evidence)) && string(JSON(c.Observations)) == string(JSON(actual.Observations)) && string(JSON(c.Causes)) == string(JSON(actual.Causes)) && string(JSON(c.ReceiverR02)) == string(JSON(actual.ReceiverR02)) && string(JSON(c.Origin237)) == string(JSON(actual.Origin237)) && string(JSON(c.ConditionsR03)) == string(JSON(actual.ConditionsR03))
}
func receiverSourceFunctionR02(s Snapshot, c BusinessCheck) (factFunction, *flowIndex211, bool) {
	if !receiverBusinessCanonicalR02(s, c) || c.ReceiverR02 == nil {
		return factFunction{}, nil, false
	}
	x := indexFlows211(s)
	if x == nil {
		return factFunction{}, nil, false
	}
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == c.Function && string(JSON(f.unit.evidence(f.decl))) == string(JSON(c.Evidence)) {
			return f, x, true
		}
	}
	return factFunction{}, nil, false
}
func receiverPlanExpressionR02(s Snapshot, c BusinessCheck, text string) (receiverValueR01, bool) {
	if len(text) == 0 || len(text) > 512 {
		return receiverValueR01{}, false
	}
	f, x, ok := receiverSourceFunctionR02(s, c)
	if !ok {
		return receiverValueR01{}, false
	}
	expr, err := parser.ParseExpr(text)
	if err != nil {
		return receiverValueR01{}, false
	}
	env := map[*ast.Object]receiverValueR01{}
	ids := map[string]*ast.Object{}
	for name, v := range c.ReceiverR02.Locals {
		o := ast.NewObj(ast.Var, name)
		ids[name] = o
		env[o] = v
	}
	fields := map[*ast.Ident]bool{}
	ast.Inspect(expr, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			fields[s.Sel] = true
		}
		return true
	})
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && !fields[id] {
			if o := ids[id.Name]; o != nil {
				id.Obj = o
			}
		}
		return true
	})
	a := receiverAnalyzerR01{x: x, dir: sourceDirectoryR04(f.unit.file.Path)}
	v, ok := a.expr(expr, f, env, map[string]bool{})
	return v, ok && v.Kind != "args"
}
func receiverRepairPlanChecksR02(s Snapshot, c BusinessCheck, d BusinessDecision) []string {
	if c.ReceiverR02 == nil {
		return nil
	}
	if !receiverBusinessCanonicalR02(s, c) {
		return []string{"RECEIVER_SOURCE_PROOF_NOT_BOUND"}
	}
	if d.Disposition == "unresolved" {
		return nil
	}
	if d.ReceiverPlanR02 == nil {
		if d.Disposition == "candidate_violation" {
			return []string{"RECEIVER_REPAIR_PLAN_REQUIRED"}
		}
		return nil
	}
	p := c.ReceiverR02
	plan := d.ReceiverPlanR02
	if plan.ProofID != p.ID || plan.Namespace != c.Requirement.Namespace || !plan.PreserveErrors || !plan.PreserveGuards || !plan.PreserveBusiness || !plan.PreserveDomain {
		return []string{"RECEIVER_REPAIR_PLAN_BINDING_OR_PRESERVATION_INVALID"}
	}
	read, rOK := receiverPlanExpressionR02(s, c, plan.ReadKey)
	write, wOK := receiverPlanExpressionR02(s, c, plan.WriteKey)
	marker, mOK := receiverPlanExpressionR02(s, c, plan.Marker)
	if !rOK || !wOK || read != p.Identifier || write != p.Identifier {
		return []string{"RECEIVER_REPAIR_PLAN_KEYS_NOT_DECLARED_IDENTIFIER"}
	}
	nonempty := mOK && marker.Kind == "literal" && marker.Literal != ""
	if mOK {
		for _, guard := range p.Nonempty {
			if marker == guard {
				nonempty = true
			}
		}
	}
	if !nonempty {
		return []string{"RECEIVER_REPAIR_PLAN_NONEMPTY_MARKER_NOT_PROVED"}
	}
	return nil
}
func receiverMarkerSourceR02(s Snapshot, c BusinessCheck, f factFunction) (*ast.CallExpr, map[string]*ast.Ident, bool) {
	if c.ReceiverR02 == nil || !receiverBusinessCanonicalR02(s, c) || string(JSON(f.unit.evidence(f.decl))) != string(JSON(c.Evidence)) {
		return nil, nil, false
	}
	locals := map[string]*ast.Ident{}
	for _, stmt := range f.decl.Body.List {
		if as, ok := stmt.(*ast.AssignStmt); ok {
			for _, e := range as.Lhs {
				if id, ok := e.(*ast.Ident); ok {
					if v, yes := c.ReceiverR02.Locals[id.Name]; yes && v.Kind != "args" {
						locals[id.Name] = id
					}
				}
			}
		}
	}
	var write *ast.CallExpr
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && sdkCallName(call, f.unit.imports) == "PutState" && string(JSON(f.unit.evidence(call))) == string(JSON(c.ReceiverR02.MarkerWrite)) {
			write = call
		}
		return true
	})
	return write, locals, write != nil && c.ReceiverR02.IdentifierLocal != "" && locals[c.ReceiverR02.IdentifierLocal] != nil
}
func receiverMarkerDomainR02(s Snapshot, c BusinessCheck, f factFunction) *MarkerInputDomain222 {
	write, _, ok := receiverMarkerSourceR02(s, c, f)
	if !ok {
		return nil
	}
	p := c.ReceiverR02
	domain := &MarkerInputDomain222{Policy: receiverReplayVersionR01, SourceDigest: s.Digest, Function: f.unit.evidence(f.decl), MarkerWrite: f.unit.evidence(write), Status: "SOURCE_GUARDED_DOMAIN", NonemptyGuard: p.IdentifierGuard, Scope: p.Scope}
	if p.Counterexample != nil {
		domain.AdmittedInputs = map[string]string{}
		for name, v := range p.Locals {
			if v.Kind != "args" {
				domain.AdmittedInputs[name] = v.eval(p.Counterexample.First)
			}
		}
	}
	return domain
}
func receiverReplayObligationR02(checks []BusinessCheck) string {
	for _, c := range checks {
		if c.ReceiverR02 != nil {
			return receiverReviewObligationR02
		}
	}
	return ""
}

const receiverReviewObligationR02 = `source_receiver_replay_r02 is a HOST source proof,not model output or execution. Its identifier_parameter binds the actual literal GetArgs argument key in this receiver shape,not a Go formal parameter. verified_local_values binds actual local names and pure helper returns. The original nonempty-input guards MUST be preserved;never reuse an empty-identifier counterexample if that guard rejects it. Copy the exact conditional counterexample inputs when explaining the shown violation;normal calls,nil SDK errors,empty marker reads,and the consistent chosen abstract applied state are assumptions,not observed persistence/commit/rollback or guaranteed exploitation. Read-error rejection and duplicate rejection precede BOTH checked writes. Normalization is only the explicit audit-policy.json rule;do not infer business requirements from helper names. For EACH candidate_violation business_decision,ADD receiver_repair_plan:{source_proof_id:exact proof_id,marker_namespace:original namespace,read_key_expression:Go string expression using verified locals/original imports,write_key_expression:same declared logical identifier,marker_value_expression:provably nonempty Go string expression,preserve_sdk_error_checks:true,preserve_original_input_guards:true,preserve_business_write_and_payload_return:true,preserve_accepted_input_domain:true}. Prefer replacing the ORIGINAL marker value by a nonempty literal;for key mismatch bind BOTH marker read/write keys to the declared logical identifier. Do not add an extra write,restrict accepted payloads,or weaken/remove guards/errors. Existing source cause IDs/repair_actions/evidence_ids and source-specific Chinese basis/preconditions/suggestion remain mandatory and must agree with the plan. Plans are checked for bounded source alignment only,not compiled patches or approved prose. If unsupported,return unresolved;never claim tested advice or whole-contract safety.`
const receiverPlanOutputContractR02 = ` When a business_check has source_receiver_replay_r02,receiver_repair_plan is additionally allowed within that business_decision and REQUIRED for candidate_violation;follow receiver_replay_review_obligations_r02 for its exact fields.All other business fields,source bindings and limits remain mandatory.This is a proposal,not execution or full prose approval. ` + receiverConditionOutputContractR03
