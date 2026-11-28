package audit

import (
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Source facts only. Attempted write, SDK error and successful Response payload
// are different observations; none establishes a committed ledger change.
type ResponsePayloadFlowFact struct {
	Version          string    `json:"version"`
	ID               string    `json:"fact_id"`
	SourceDigest     string    `json:"source_digest"`
	Caller           string    `json:"caller"`
	Helper           string    `json:"helper"`
	Parameter        string    `json:"helper_parameter"`
	CallerDefinition Evidence  `json:"caller_definition"`
	CallerArgument   Evidence  `json:"caller_argument"`
	Call             Evidence  `json:"caller_return_call"`
	Write            Evidence  `json:"attempted_sdk_write"`
	ErrorReturn      *Evidence `json:"error_return,omitempty"`
	SuccessReturn    Evidence  `json:"success_return"`
	SDKErrorMode     string    `json:"sdk_error_mode"`
	SuccessKind      string    `json:"success_payload_kind"`
	SuccessLiteral   *string   `json:"success_literal,omitempty"`
	Scope            string    `json:"scope"`
	Obligation       string    `json:"review_obligation"`
}

const ResponsePayloadFlowVersion = "source-response-payload-flow/1.0"

// The small caller language has no calls, callbacks, branches or extra writes.
// Identifiers are reported as source expressions, never as observed values.
func payloadExpression(e ast.Expr, budget *int) bool {
	*budget--
	if *budget < 0 {
		return false
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Obj != nil && x.Obj.Kind == ast.Var && x.Name != "_"
	case *ast.BasicLit:
		v, err := strconv.Unquote(x.Value)
		return x.Kind == token.STRING && err == nil && len(v) <= 4096
	case *ast.ParenExpr:
		return payloadExpression(x.X, budget)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && payloadExpression(x.X, budget) && payloadExpression(x.Y, budget)
	}
	return false
}

func payloadWriteGuard(stmt ast.Stmt, u *factUnit) (*ast.CallExpr, *Evidence, bool) {
	write, ok := checkedCall(stmt, u)
	if !ok {
		return nil, nil, false
	}
	g := stmt.(*ast.IfStmt)
	a := g.Init.(*ast.AssignStmt)
	if a.Tok != token.DEFINE {
		return nil, nil, false
	}
	errID := a.Lhs[0].(*ast.Ident)
	call := g.Body.List[0].(*ast.ReturnStmt).Results[0].(*ast.CallExpr)
	if !staticSDKCall(call, u, "Error") || len(call.Args) != 1 {
		return nil, nil, false
	}
	message, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(message.Args) != 0 || message.Ellipsis.IsValid() {
		return nil, nil, false
	}
	method, ok := message.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Error" {
		return nil, nil, false
	}
	obj, ok := method.X.(*ast.Ident)
	if !ok || obj.Obj == nil || obj.Obj != errID.Obj {
		return nil, nil, false
	}
	e := u.evidence(g.Body.List[0])
	return write, &e, true
}

func responsePayloadFlow(s Snapshot, caller factFunction, functions map[string][]factFunction, ref SDKReference) (ResponsePayloadFlowFact, bool) {
	bad := ResponsePayloadFlowFact{}
	if s.legacyResponsePayloads || s.legacyDomainReview || s.legacyReviewBounds || !declaredSDKResponse(caller) || len(caller.decl.Body.List) < 1 || len(caller.decl.Body.List) > 128 {
		return bad, false
	}
	if _, ok := responseStringParameter(caller.decl); !ok {
		return bad, false
	}
	for _, stmt := range caller.decl.Body.List[:len(caller.decl.Body.List)-1] {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 || a.Tok != token.DEFINE && a.Tok != token.ASSIGN {
			return bad, false
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		budget := 128
		if !ok || id.Obj == nil || id.Name == "_" || !payloadExpression(a.Rhs[0], &budget) {
			return bad, false
		}
	}
	ret, ok := caller.decl.Body.List[len(caller.decl.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return bad, false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return bad, false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || len(functions[id.Name]) != 1 {
		return bad, false
	}
	helper := functions[id.Name][0]
	if helper.unit.tree.Name.Name != caller.unit.tree.Name.Name || !declaredSDKResponse(helper) || len(helper.decl.Body.List) != 2 || id.Obj != nil && id.Obj.Decl != helper.decl {
		return bad, false
	}
	// Scope validation also rejects different directories, cross-file builtin
	// shadows and duplicate symbols; require the directory explicitly below.
	if path.Dir(caller.unit.file.Path) != path.Dir(helper.unit.file.Path) || !responseStringScope(s, caller, helper, functions) {
		return bad, false
	}
	param, ok := responseStringParameter(helper.decl)
	budget := 128
	if !ok || !payloadExpression(call.Args[0], &budget) {
		return bad, false
	}
	write, errorReturn, checked := payloadWriteGuard(helper.decl.Body.List[0], helper.unit)
	mode := "CHECKED_REJECT"
	if !checked {
		a, ok := helper.decl.Body.List[0].(*ast.AssignStmt)
		if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return bad, false
		}
		blank, ok := a.Lhs[0].(*ast.Ident)
		if !ok || blank.Name != "_" {
			return bad, false
		}
		write, ok = a.Rhs[0].(*ast.CallExpr)
		if !ok {
			return bad, false
		}
		mode = "DISCARDED"
	}
	if sdkCallName(write, helper.unit.imports) != "PutState" || ref.Methods["PutState"] == "" || write.Ellipsis.IsValid() || len(write.Args) != 3 {
		return bad, false
	}
	for _, arg := range write.Args[:2] {
		lit, ok := arg.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return bad, false
		}
		v, e := strconv.Unquote(lit.Value)
		if e != nil || len(v) > 4096 {
			return bad, false
		}
	}
	value, ok := write.Args[2].(*ast.Ident)
	if !ok || value.Obj != param.Obj {
		return bad, false
	}
	success, ok := helper.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(success.Results) != 1 {
		return bad, false
	}
	sc, ok := success.Results[0].(*ast.CallExpr)
	if !ok || !staticSDKCall(sc, helper.unit, "Success") || len(sc.Args) != 1 {
		return bad, false
	}
	conv, ok := sc.Args[0].(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 || conv.Ellipsis.IsValid() {
		return bad, false
	}
	array, ok := conv.Fun.(*ast.ArrayType)
	if !ok || array.Len != nil {
		return bad, false
	}
	byteType, ok := array.Elt.(*ast.Ident)
	if !ok || byteType.Name != "byte" || byteType.Obj != nil {
		return bad, false
	}
	f := ResponsePayloadFlowFact{Version: ResponsePayloadFlowVersion, SourceDigest: s.Digest, Caller: caller.decl.Name.Name, Helper: helper.decl.Name.Name, Parameter: param.Name, CallerDefinition: caller.unit.evidence(caller.decl), CallerArgument: caller.unit.evidence(call.Args[0]), Call: caller.unit.evidence(call), Write: helper.unit.evidence(write), ErrorReturn: errorReturn, SuccessReturn: helper.unit.evidence(success), SDKErrorMode: mode, Scope: "Bounded closed caller and one literal-key PutState Response helper; syntax/data provenance only, assuming well-typed source. Attempted write is not successful persistence. No source execution, SDK runtime/callback, routing, shared instance, concurrency, ledger commit/rollback or business-validity proof.", Obligation: "Compare persistence and success-response requirements separately against explicit source business declarations. A constant acknowledgement may be intentional; never assume it must echo the input. Changing the caller argument alone leaves a literal Success payload unchanged. DISCARDed SDK errors are not checks: add/reject errors when required, do not describe nonexistent checks as preserved. Address the actual success payload in reason/preconditions and advice, retain original proposals, never claim a tested patch."}
	switch returned := conv.Args[0].(type) {
	case *ast.Ident:
		if returned.Obj != param.Obj {
			return bad, false
		}
		f.SuccessKind = "HELPER_PARAMETER"
	case *ast.BasicLit:
		v, err := strconv.Unquote(returned.Value)
		if returned.Kind != token.STRING || err != nil || len(v) > 4096 {
			return bad, false
		}
		f.SuccessKind = "STRING_LITERAL"
		f.SuccessLiteral = &v
	default:
		return bad, false
	}
	f.ID = "rf_" + Hash([]byte(ResponsePayloadFlowVersion + "\x00" + string(JSON(f))))[:32]
	if len(JSON(f)) > 8000 {
		return bad, false
	}
	return f, true
}

func SourceResponsePayloadFlows(s Snapshot) []ResponsePayloadFlowFact {
	if s.legacyResponsePayloads || s.legacyReviewBounds || s.legacyDomainReview {
		return nil
	}
	index := s.decisionProofs
	if index == nil {
		index = buildDecisionProofs(s)
	}
	return append([]ResponsePayloadFlowFact(nil), index.payloads...)
}

func responsePayloadsForFinding(s Snapshot, f Finding) []ResponsePayloadFlowFact {
	out := []ResponsePayloadFlowFact{}
	for _, flow := range SourceResponsePayloadFlows(s) {
		if (f.Category == "CM-G03" && factOverlaps(f.Evidence, flow.CallerDefinition)) || (f.Category == "CM-G04" && factOverlaps(f.Evidence, flow.Write)) {
			out = append(out, flow)
		}
	}
	return out
}

func responseLiteralMention(text, literal string) bool {
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("。；;\n", r) }) {
		returned := strings.Contains(part, "返回") || strings.Contains(part, "Success") || strings.Contains(part, "载荷") || strings.Contains(part, "payload")
		value := strings.Contains(part, literal)
		if literal == "" {
			value = strings.Contains(part, `""`) || strings.Contains(part, "空串") || strings.Contains(part, "空字符串")
		}
		if returned && value {
			return true
		}
	}
	return false
}

var responseAdviceAction = regexp.MustCompile(`(?:修改|调整|替换|改为|保留|保持)[^。；;\n]{0,24}(?:[A-Za-z_][A-Za-z0-9_]*\.Success|成功返回|返回载荷|返回值|响应载荷)|(?:[A-Za-z_][A-Za-z0-9_]*\.Success|成功返回|返回载荷|返回值|响应载荷)[^。；;\n]{0,24}(?:修改|调整|替换|改为|保留|保持)`)

// Finite coverage obligations only. Mentioning/editing Success is NOT proof
// that a repair is semantically valid, compiled or matches a business policy.
func responsePayloadFieldFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, flow := range responsePayloadsForFinding(s, f) {
		if flow.SuccessLiteral != nil {
			if !responseLiteralMention(f.Reason+"\n"+f.Preconditions, *flow.SuccessLiteral) {
				out = append(out, RepairFieldFailure{"reason", "RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED", f.Reason})
			}
			text := strings.NewReplacer("`", "", " ", "", "\t", "").Replace(f.Suggestion)
			explicitReturnCode := strings.Contains(text, "return") && strings.Contains(text, ".Success(")
			addressed := responseAdviceAction.MatchString(text) || explicitReturnCode || allowedAckAdvice187(s, f, text)
			if responseExplanationsEnabled189(s) {
				addressed = responseAdviceAddressed189(s, flow, text)
			}
			if returnTopicQualityEnabled190(s) {
				addressed = responseAdviceAddressed190(s, flow, text)
			}
			if responseCompositionEnabled191(s) {
				addressed = responseAdviceAddressed191(s, flow, text)
			}
			if !addressed {
				out = append(out, RepairFieldFailure{"suggestion", "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED", f.Suggestion})
			}
		}
		if flow.SDKErrorMode != "DISCARDED" {
			continue
		}
		if returnTopicQualityEnabled190(s) {
			for _, failure := range discardedErrorTextFailures190(flow, f.Reason, f.Preconditions, f.Suggestion, basis) {
				if failure.Check != "RESPONSE_ERROR_JUDGMENT_EVENT_NOT_PRESENT" {
					out = append(out, failure)
				}
			}
			continue
		}
		pattern := regexp.MustCompile(`(?:保留|保持)[^。；;\n]{0,12}` + regexp.QuoteMeta(flow.Helper) + `[^。；;\n]{0,16}(?:错误检查|错误处理)|` + regexp.QuoteMeta(flow.Helper) + `(?:中|内)(?:已|已经)(?:检查|处理)`)
		for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
			text := strings.NewReplacer("`", "", " ", "", "\t", "").Replace(v.text)
			if pattern.MatchString(text) {
				out = append(out, RepairFieldFailure{v.field, "RESPONSE_DISCARDED_ERROR_CHECK_NOT_PRESENT", v.text})
			}
		}
	}
	return out
}

func responsePayloadPrompt(s Snapshot, base string) string {
	base = sourceEventPrompt189(s, base)
	base = returnTopicQualityPrompt190(s, base)
	base = responseCompositionPrompt191(s, base)
	base = responsePredicatePrompt192(s, base)
	if len(SourceResponsePayloadFlows(s)) == 0 {
		return base
	}
	if !s.legacyReturnContracts {
		if returnAdviceEnabled188(s) {
			return appendResponseGuide191(s, base+compactResponsePayloadContract187, sourceReturnAdviceContract188)
		}
		return base + compactResponsePayloadContract187
	}
	return base + responsePayloadContract
}

const responsePayloadContract = ` RESPONSE PAYLOAD FACTS: response_payload_flows bind attempted PutState, checked/discarded SDK error and actual Success payload separately. Read complete source business declarations: constant acknowledgement can be explicitly permitted, never replace it with input automatically. A caller-argument fix alone cannot change a literal Success payload. For retained findings with literal response, mention that actual literal (including empty string) and explicitly address the Success/return payload in advice; preserve it only when declared behavior permits it. A discarded error is not an existing check to preserve. Explain empty-history delimiters, do not infer nonempty prior values from arbitrary prior input, and distinguish SDK write success from Success returned despite write failure. These rf_ facts are context only, not claims.fact_id or precondition_cases. Do not invent an extra category, execution or approval. `
