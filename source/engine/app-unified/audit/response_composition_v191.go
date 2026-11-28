package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

func responseCompositionEnabled191(s Snapshot) bool {
	return returnTopicQualityEnabled190(s) && !s.legacyResponseComposition191
}

// Only exact, owned prompt decorations are idempotent. User source and data are
// never edited, and arbitrary similar prose is never used as a deduplication key.
func appendResponseGuide191(s Snapshot, base, guide string) string {
	if responseCompositionEnabled191(s) && strings.Contains(base, guide) {
		return base
	}
	return base + guide
}

// Source scope resolution is deliberately smaller than Go type checking. The
// existing closed caller fact binds a real declaration. Parse its exact bytes
// to resolve parameters and local objects; package globals and new declarations
// in a proposed patch are outside this simple input-edit checker.
func callerInputObjects191(s Snapshot, flow ResponsePayloadFlowFact) map[string]bool {
	out := map[string]bool{}
	if flow.SourceDigest != s.Digest || ValidateEvidence(s, flow.CallerDefinition) != nil {
		return out
	}
	tree, err := parser.ParseFile(token.NewFileSet(), "caller.go", "package editbinding\n"+flow.CallerDefinition.Quote, 0)
	if err != nil || len(tree.Decls) != 1 {
		return out
	}
	fn, ok := tree.Decls[0].(*ast.FuncDecl)
	if !ok || fn.Name.Name != flow.Caller || fn.Body == nil {
		return out
	}
	param, ok := responseStringParameter(fn)
	if !ok || param.Obj == nil {
		return out
	}
	out[param.Name] = true
	for _, stmt := range fn.Body.List {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE {
			continue
		}
		for _, node := range a.Lhs {
			if id, ok := node.(*ast.Ident); ok && id.Obj != nil && id.Obj.Decl == a && id.Name != "_" {
				out[id.Name] = true
			}
		}
	}
	return out
}

func callerScopeAt191(flow ResponsePayloadFlowFact, text string, start int) bool {
	// Resolve EACH occurrence independently. A caller example cannot license a
	// later helper example or another sentence without an explicit scope label.
	prefix := strings.ReplaceAll(text[:start], "`", "")
	if end := strings.LastIndexAny(prefix, "。；;\n"); end >= 0 {
		prefix = strings.TrimLeft(prefix[end:], "。；;\n")
	}
	caller, helper := -1, -1
	for _, item := range []struct {
		name string
		at   *int
	}{{flow.Caller, &caller}, {flow.Helper, &helper}} {
		p := regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:在|于|将|把)?` + regexp.QuoteMeta(item.name) + `(?:函数)?(?:中|内|里)`)
		for _, loc := range p.FindAllStringIndex(prefix, -1) {
			*item.at = loc[0]
		}
	}
	return caller >= 0 && caller > helper
}

func successExampleParameter191(text string) string {
	expr, err := parser.ParseExpr(text)
	if err != nil {
		return ""
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return ""
	}
	conv, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 {
		return ""
	}
	id, ok := conv.Args[0].(*ast.Ident)
	if !ok {
		return ""
	}
	return id.Name
}

func helperSuccessExampleFailures191(s Snapshot, flow ResponsePayloadFlowFact, suggestion string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	for _, b := range responseEditScopeBindings191(s, flow, suggestion) {
		if !b.Bound {
			out = append(out, RepairFieldFailure{"suggestion", "SOURCE_RETURN_SUCCESS_EXAMPLE_PARAMETER_NOT_BOUND", suggestion})
		}
	}
	return out
}

func responseAdviceAddressed191(s Snapshot, flow ResponsePayloadFlowFact, text string) bool {
	text = strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(text)
	if sourceAckRetention193(s, flow, text) {
		return true
	}
	if responseAdviceAddressed190(s, flow, text) {
		return true
	}
	currentInput := false
	for _, check := range SourceReturnChecks(s) {
		currentInput = currentInput || check.FlowID == flow.ID && check.Contract != nil && check.Contract.Mode == "CURRENT_INPUT"
	}
	if !currentInput {
		return false
	}
	p := regexp.MustCompile(`(?:使|让)?` + regexp.QuoteMeta(flow.Helper) + `(?:的)?成功(?:返回|响应|载荷)(?:使用|采用)(?:其)?(?:实际)?参数` + regexp.QuoteMeta(flow.Parameter) + `(?:[^A-Za-z0-9_]|$)`)
	for _, loc := range p.FindAllStringIndex(text, -1) {
		if !negativeCodeExample190(text, loc[0], loc[1]) && !excludedOccurrence190(text, loc[0], loc[1]) && !negatedEventClause189(text, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

const responseCompositionGuide191 = ` CROSS-TOPIC SOURCE CONSISTENCY: the main candidate and return_contract_decisions may cover complementary edits, but ALL reason/basis/conditions must remain consistent with the actual write and actual Success separately. A literal Success is not generally the current input even when PutState writes that input. An EXPLICIT caller-side response wrapper may use that caller's real parameter/local, only after propagating failed helper Response; the existing-helper replacement still uses its actual helper parameter. Name each edit scope, use the source's actual names, preserve required SDK imports and error handling; a source-bound example is not a compiled patch. Validated same-source return topics can satisfy ONLY omitted literal/action coverage, with host provenance; they cannot cancel a contradiction or approve business policy. `

func responseCompositionPrompt191(s Snapshot, base string) string {
	if responseCompositionEnabled191(s) && len(SourceResponsePayloadFlows(s)) > 0 {
		return appendResponseGuide191(s, base, responseCompositionGuide191)
	}
	return base
}

// This finite check rejects unconditional CURRENT source identity assertions
// when a source-bound literal counterexample exists. It does not decide the
// meaning of arbitrary Chinese, conditional equality or a proposed new patch.
func responseIdentityFailures191(s Snapshot, flow ResponsePayloadFlowFact, reason, preconditions, suggestion, basis string) []RepairFieldFailure {
	if !responseCompositionEnabled191(s) || flow.SuccessLiteral == nil || flow.SourceDigest != s.Digest || ValidateEvidence(s, flow.CallerDefinition) != nil {
		return nil
	}
	input := ""
	tree, err := parser.ParseFile(token.NewFileSet(), "caller.go", "package editbinding\n"+flow.CallerDefinition.Quote, 0)
	if err != nil || len(tree.Decls) != 1 {
		return nil
	}
	fn, ok := tree.Decls[0].(*ast.FuncDecl)
	if !ok {
		return nil
	}
	param, ok := responseStringParameter(fn)
	if !ok {
		return nil
	}
	input = param.Name
	proved := false
	for _, c := range SourceReturnChecks(s) {
		proved = proved || c.FlowID == flow.ID && c.SourceDigest == s.Digest && c.Witness != nil && c.Witness.SuccessPayload != nil && *c.Witness.SuccessPayload == *flow.SuccessLiteral && *c.Witness.SuccessPayload != c.Witness.Input
	}
	if !proved {
		return nil
	}
	pattern := regexp.MustCompile(`(?:写入[/／和与及、]返回|成功(?:响应|返回|载荷)|返回(?:值|载荷)?)(?:内容)?(?:的)?(?:均|都)?(?:正是|就是|等于|是|为)(?:本次|当前)(?:输入|入参|` + regexp.QuoteMeta(input) + `)`)
	out := []RepairFieldFailure{}
	for _, v := range []struct{ field, text string }{{"reason", reason}, {"preconditions", preconditions}, {"suggestion", suggestion}, {"basis", basis}} {
		text := strings.NewReplacer(" ", "", "\t", "", "`", "").Replace(v.text)
		for _, loc := range pattern.FindAllStringIndex(text, -1) {
			before := text[:loc[0]]
			if cut := strings.LastIndexAny(before, "。；;\n"); cut >= 0 {
				before = before[cut:]
			}
			conditional := regexp.MustCompile(`(?:当|仅在)[^。；;\n]{1,48}(?:时|情况下)`).MatchString(before) || strings.Contains(before, "修复后") || strings.Contains(before, "修改后")
			if !conditional && !excludedOccurrence190(text, loc[0], loc[1]) && !negatedEventClause189(text, loc[0], loc[1]) {
				out = append(out, RepairFieldFailure{v.field, "SOURCE_LITERAL_RESPONSE_NOT_CURRENT_INPUT", v.text})
				break
			}
		}
	}
	return out
}

type ResponseCoverageBinding191 struct {
	Version        string   `json:"version"`
	Actor          string   `json:"actor"`
	SourceDigest   string   `json:"source_digest"`
	CandidateID    string   `json:"candidate_id"`
	FlowID         string   `json:"payload_fact_id"`
	TopicID        string   `json:"return_check_id"`
	DeclarationID  string   `json:"declaration_id"`
	ProposalSHA256 string   `json:"topic_proposal_sha256"`
	CoveredChecks  []string `json:"covered_initial_failures"`
	Scope          string   `json:"scope"`
}

type ResponseEditScopeBinding191 struct {
	Version         string   `json:"version"`
	Actor           string   `json:"actor"`
	SourceDigest    string   `json:"source_digest"`
	FlowID          string   `json:"payload_fact_id"`
	ModelTextSHA256 string   `json:"model_suggestion_sha256"`
	Expression      string   `json:"expression"`
	Function        string   `json:"function"`
	Identifier      string   `json:"identifier"`
	Kind            string   `json:"scope_kind"`
	Bound           bool     `json:"bound_to_original_parameter_or_local"`
	Evidence        Evidence `json:"scope_evidence"`
	Limit           string   `json:"limit"`
}

func responseEditScopeBindings191(s Snapshot, flow ResponsePayloadFlowFact, suggestion string) []ResponseEditScopeBinding191 {
	if !responseCompositionEnabled191(s) {
		return nil
	}
	text := strings.NewReplacer(" ", "", "\t", "", "\r", "").Replace(suggestion)
	locals := callerInputObjects191(s, flow)
	out := []ResponseEditScopeBinding191{}
	for _, loc := range successExample188.FindAllStringIndex(text, -1) {
		if negativeCodeExample190(text, loc[0], loc[1]) || attributedBoundsCriticismConfigured(text, loc[0], loc[1], false) || quotedInvalidSDKReference(text, loc[0], loc[1]) {
			continue
		}
		name := successExampleParameter191(text[loc[0]:loc[1]])
		b := ResponseEditScopeBinding191{"source-success-edit-scope/1.0", "HOST_SOURCE_VERIFIER", s.Digest, flow.ID, Hash([]byte(suggestion)), text[loc[0]:loc[1]], flow.Helper, name, "EXISTING_HELPER_PARAMETER", name == flow.Parameter, flow.SuccessReturn, "Finite original-source identifier binding only. A caller wrapper still needs actual SDK imports and a Response failure guard. Whole patch compilation, execution and business approval remain unverified."}
		if callerScopeAt191(flow, text, loc[0]) {
			b.Function, b.Kind, b.Evidence, b.Bound = flow.Caller, "EXPLICIT_CALLER_PARAMETER_OR_LOCAL", flow.CallerDefinition, locals[name]
		}
		out = append(out, b)
	}
	return out
}

func validatedReturnTopics191(s Snapshot, decisions []SourceReturnDecision) []SourceReturnCheck {
	if !responseCompositionEnabled191(s) {
		return nil
	}
	checks := SourceReturnChecks(s)
	known := map[string]bool{}
	seen := map[string]bool{}
	for _, c := range checks {
		known[c.ID] = true
	}
	for _, d := range decisions {
		if !known[d.ID] || seen[d.ID] {
			return nil
		}
		seen[d.ID] = true
	}
	// One unknown/missing topic cannot authorize coverage, while independently
	// validated other topics remain available. Foreign or duplicate IDs fail all.
	validated, _ := applySourceReturnReview(s, checks, decisions)
	return validated
}

func composeResponseCoverage191(s Snapshot, id string, f Finding, checks []string, topics []SourceReturnCheck) ([]string, []ResponseCoverageBinding191) {
	if !responseCompositionEnabled191(s) {
		return checks, nil
	}
	needed := map[string]bool{}
	for _, c := range checks {
		if c == "RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED" || c == "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED" {
			needed[c] = true
		}
	}
	if len(needed) == 0 {
		return checks, nil
	}
	bindings := []ResponseCoverageBinding191{}
	for _, flow := range responsePayloadsForFinding(s, f) {
		if flow.SuccessLiteral == nil {
			continue
		}
		covered := false
		for _, topic := range topics {
			if topic.SourceDigest != s.Digest || topic.FlowID != flow.ID || topic.Contract == nil || topic.Contract.SourceDigest != s.Digest || topic.Proposal == nil || len(topic.Checks) != 0 || (topic.Status != "SOURCE_RELATION_REVIEW_REQUIRED" && topic.Status != "SOURCE_MISMATCH_REVIEW_REQUIRED") {
				continue
			}
			d := topic.Proposal
			if !responseLiteralMention(d.Basis+"\n"+d.Preconditions, *flow.SuccessLiteral) || !responseAdviceAddressed191(s, flow, d.Suggestion) {
				continue
			}
			codes := []string{}
			for _, code := range []string{"RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED", "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED"} {
				if needed[code] {
					codes = append(codes, code)
				}
			}
			version := "response-topic-coverage/1.0"
			if gatePrecisionEnabled193(s) {
				version = "response-topic-coverage/1.1"
			}
			bindings = append(bindings, ResponseCoverageBinding191{version, "HOST_SOURCE_VERIFIER", s.Digest, id, flow.ID, topic.ID, topic.Contract.ID, Hash(JSON(d)), codes, "Only finite omitted literal/action coverage is composed from this independently checked same-source topic. Original model text and failures retained; not semantic, patch or business approval."})
			covered = true
			break
		}
		if !covered {
			return checks, nil
		}
	}
	if len(bindings) == 0 {
		return checks, nil
	}
	out := []string{}
	for _, c := range checks {
		if !needed[c] {
			out = append(out, c)
		}
	}
	return out, bindings
}
