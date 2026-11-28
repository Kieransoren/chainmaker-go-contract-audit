package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const nestedReplayVersion = "business-replay-delegation/1.2"
const nestedMarkerInputCause = "NESTED_MARKER_VALUE_NOT_GUARANTEED_NONEMPTY"
const nestedMarkerErrorCause = "NESTED_MARKER_WRITE_ERROR_DISCARDED"

const nestedMarkerReviewObligations = `Some bound marker writes use the admitted business value rather than a constant. When marker_value_input_key is present, read the resolved marker value argument and do not interpret marker_constant as a literal. NESTED_MARKER_VALUE_NOT_GUARANTEED_NONEMPTY concerns the nonempty marker policy; recommend a nonempty marker while preserving accepted business values. NESTED_MARKER_WRITE_ERROR_DISCARDED concerns an unchecked marker SDK result; keep the existing signature and propagate the marker-write error to the checked caller. Distinguish business-write and marker-write roles. Neither cause establishes a committed state change or a repeated-call outcome. Explain the source policy and preserve the existing input, read and write guarantees.`

// The caller has already regenerated and bound the full business proof.
func boundDiscardedMarkerOperation(c BusinessCheck) *NestedSDKOperation {
	if c.ToolVersion != nestedReplayVersion || c.Delegation == nil || len(c.Delegation.Operations) != 3 {
		return nil
	}
	marker := &c.Delegation.Operations[2]
	if marker.Method != "PutState" || marker.ErrorFlow != "DISCARDED_THEN_NIL" || marker.Discard == nil {
		return nil
	}
	return marker
}

var explicitNonNilPutState = regexp.MustCompile(`(?i)^PutState[ 	]*返回(?:了)?[ 	]*非[ 	]*nil[ 	]*错误$`)
var explicitNilPutState = regexp.MustCompile(`(?i)PutState[ 	]*返回(?:了)?[ 	]*nil(?:[ 	]*错误)?\b`)
var markerWriteRole = regexp.MustCompile(`(?i)(?:标记写入|marker[ 	]+write)`)
var ambiguousMarkerPremise = regexp.MustCompile(`(?i)(?:GetState|业务写入|business[ 	]+write|同时|either|或者|可能|不要求|无需|不会|不是|并非|假称|声称|not\b|without\b)`)
var sdkErrorPreservationDirective = regexp.MustCompile(`^(?:请|建议)?[ 	]*(?:保留|保持|维持)`)
var sdkErrorAlreadyPropagated = regexp.MustCompile(`错误(?:都|均|全部)?(?:已经|已被|被|已)`)

// Admit only an explicit non-nil outcome attached to the bound marker role.
// Other SDK operations still use the ordinary contradiction checks.
func boundMarkerRolePhrase(op NestedSDKOperation, prefix string) bool {
	if ambiguousMarkerPremise.MatchString(prefix) {
		return false
	}
	if markerWriteRole.MatchString(prefix) {
		return true
	}
	// Bind the name of the immediate marker callee or the function that
	// discards the error. Never infer the operation from method name alone.
	callee := ""
	if expression, err := parser.ParseExpr(op.Call.Quote); err == nil {
		if call, ok := expression.(*ast.CallExpr); ok {
			if name, ok := call.Fun.(*ast.Ident); ok {
				callee = name.Name
			}
		}
	}
	for _, name := range []string{callee, op.DiscardFunction} {
		if name != "" && regexp.MustCompile(`\b`+regexp.QuoteMeta(name)+`\b`).MatchString(prefix) {
			return true
		}
	}
	return false
}

const nestedReplayScope = "Bounded supplied-source delegation and at most four transparent SDK wrapper declarations per operation. Object-bound arguments preserve namespace/key/value origins. Operation order and propagated versus discarded errors are recorded separately. Optional empty-identifier rejection is preserved. Normal calls, nil SDK errors and a consistent chosen marker view are assumptions for replay scenarios, not observations. No real SDK, commit, rollback, concurrency, complete contract safety or tested patch proof."

const nestedSDKObligations = `For business-replay-delegation/1.2, nested_sdk_operations are ordered marker-read, business-write, marker-write source facts. PROPAGATED describes an SDK error returned through every wrapper and checked by the target. DISCARDED_THEN_NIL means a wrapper discards the actual SDK error; the caller's err check cannot recover it. That is a separate CM-G04 candidate even when replay marker keys align. A business-write failure can reach a source success response only when the earlier marker read succeeds and is empty, the identifier guard (if present) admits the input, and the later marker write succeeds. Do not claim a failed write took effect, a transaction committed, or rollback was bypassed. Preserve the actual empty_identifier_guard; absence/presence is bound source syntax, not a new input policy. Empty payload remains admitted in this supported shape. Repair the wrapper error return AND keep callers, signatures, namespaces, current payload and all other SDK error guards. Follow the bound source evidence across files; never replace a caller span with invented expanded source. These are bounded facts, not approval of full model prose or executable patches.`

// Values remain either literal bytes or a bound entry-input key. A same-spelled
// identifier from another scope cannot substitute for an ast.Object binding.
type NestedSDKValue struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type NestedSDKOperation struct {
	Method          string           `json:"sdk_method"`
	Arguments       []NestedSDKValue `json:"resolved_arguments"`
	ErrorFlow       string           `json:"sdk_error_flow"`
	Call            Evidence         `json:"target_call"`
	SDKCall         Evidence         `json:"sdk_call"`
	Evidence        []Evidence       `json:"call_chain_evidence"`
	Discard         *Evidence        `json:"discarded_error_statement,omitempty"`
	DiscardFunction string           `json:"discard_function,omitempty"`
}

func nestedValue(e ast.Expr, env map[*ast.Object]delegationValue) (NestedSDKValue, bool) {
	if s, ok := literalString(e); ok {
		return NestedSDKValue{"literal", s}, true
	}
	if id, ok := e.(*ast.Ident); ok && id.Obj != nil {
		v, found := env[id.Obj]
		if found && (v.kind == "string" || v.kind == "literal") {
			return NestedSDKValue{v.kind, v.key}, true
		}
	}
	return NestedSDKValue{}, false
}

func nestedResult(f factFunction, method string) bool {
	r := f.decl.Type.Results
	want := []string{"error"}
	if method == "GetState" {
		want = []string{"string", "error"}
	}
	if r == nil || len(r.List) != len(want) {
		return false
	}
	for i, field := range r.List {
		if len(field.Names) != 0 || !namedBuiltinR03(field.Type, want[i]) {
			return false
		}
	}
	return true
}

// Resolve one SDK operation; wrappers may only return a call or explicitly
// discard that call's error and return nil. No uploaded function is executed.
func nestedSDKCall(x *flowIndex211, caller factFunction, call *ast.CallExpr, env map[*ast.Object]delegationValue, method string, seen map[*ast.FuncDecl]bool, depth int) (*NestedSDKOperation, bool) {
	if call == nil || call.Ellipsis.IsValid() || depth > 4 {
		return nil, false
	}
	if sdkCallName(call, caller.unit.imports) == method {
		arity := 3
		if method == "GetState" {
			arity = 2
		}
		if len(call.Args) != arity {
			return nil, false
		}
		args := []NestedSDKValue{}
		for _, a := range call.Args {
			v, ok := nestedValue(a, env)
			if !ok {
				return nil, false
			}
			args = append(args, v)
		}
		ev := caller.unit.evidence(call)
		return &NestedSDKOperation{Method: method, Arguments: args, ErrorFlow: "PROPAGATED", Call: ev, SDKCall: ev, Evidence: []Evidence{ev}}, true
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || len(x.functions[id.Name]) != 1 || depth == 4 {
		return nil, false
	}
	f := x.functions[id.Name][0]
	if seen[f.decl] || f.decl.Recv != nil || f.decl.Body == nil || sourceDirectoryR04(f.unit.file.Path) != sourceDirectoryR04(caller.unit.file.Path) || f.unit.tree.Name.Name != caller.unit.tree.Name.Name || !nestedResult(f, method) {
		return nil, false
	}
	params, kinds, ok := delegationParameters(f)
	if !ok || len(params) != len(call.Args) {
		return nil, false
	}
	bound := map[*ast.Object]delegationValue{}
	for i, p := range params {
		v, found := nestedValue(call.Args[i], env)
		if !found || kinds[i] != "string" {
			return nil, false
		}
		bound[p.Obj] = delegationValue{v.Kind, v.Value}
	}
	inner, transparent := delegationReturn(f)
	discarded := false
	if !transparent && method == "PutState" && len(f.decl.Body.List) == 2 {
		a, aok := f.decl.Body.List[0].(*ast.AssignStmt)
		r, rok := f.decl.Body.List[1].(*ast.ReturnStmt)
		if aok && a.Tok == token.ASSIGN && len(a.Lhs) == 1 && len(a.Rhs) == 1 && namedBuiltinR03(a.Lhs[0], "_") && rok && len(r.Results) == 1 && namedBuiltinR03(r.Results[0], "nil") {
			inner, discarded = a.Rhs[0].(*ast.CallExpr)
		}
	}
	if !transparent && !discarded {
		return nil, false
	}
	seen[f.decl] = true
	op, ok := nestedSDKCall(x, f, inner, bound, method, seen, depth+1)
	delete(seen, f.decl)
	if !ok {
		return nil, false
	}
	if discarded {
		op.ErrorFlow = "DISCARDED_THEN_NIL"
		ev := f.unit.evidence(f.decl.Body.List[0])
		op.Discard = &ev
		op.DiscardFunction = f.decl.Name.Name
	}
	op.Call = caller.unit.evidence(call)
	op.Evidence = append([]Evidence{op.Call, f.unit.evidence(f.decl)}, op.Evidence...)
	return op, true
}

// These facts enter the same review queue as static candidates. A consistent
// replay marker does not suppress an independent state-write error candidate.
func nestedSDKErrorFindings(s Snapshot, checks []BusinessCheck) []Finding {
	out := []Finding{}
	seen := map[string]bool{}
	for _, c := range checks {
		if c.ToolVersion != nestedReplayVersion || c.Delegation == nil || !delegatedReplayCanonical(s, c) {
			continue
		}
		for i, op := range c.Delegation.Operations {
			if op.ErrorFlow != "DISCARDED_THEN_NIL" || op.Discard == nil {
				continue
			}
			f := Finding{Category: "CM-G04", Title: "多层状态写入错误被辅助函数丢弃（候选）", Severity: "Medium", Kind: "HEURISTIC", Origin: "SOURCE_TOOL", Function: op.DiscardFunction, Evidence: *op.Discard,
				Fact:          "Bound SDK PutState error is explicitly discarded by a wrapper returning nil; the outer error check sees that nil.",
				Reason:        "业务写入的 PutState 错误在辅助函数中被丢弃，辅助函数返回 nil，外层错误检查无法接收到该写入错误；在其他必要条件满足时仍可到达源码成功响应。",
				Preconditions: "正常源码调用返回；已有标识守卫允许输入；前序标记 GetState 返回空字符串且错误为 nil；业务 PutState 返回错误，但后续标记 PutState 返回 nil。仅说明源码响应路径，不证明失败写入生效、链上提交或回滚被绕过。",
				Suggestion:    "在丢弃错误的辅助函数中返回内层状态写入调用的 error，保留原 error 返回签名和调用点检查；保留原有输入守卫、空业务值、状态键和值、重复拒绝及 GetState/PutState 错误处理。补丁尚未编译或执行验证。", Review: "UNREVIEWED", Verification: "UNVERIFIED"}
			if i == 2 {
				f.Reason = "标记写入的 PutState 错误在辅助函数中被丢弃，辅助函数返回 nil，外层检查无法收到该错误。"
				f.Preconditions = "源码到达标记写入需要已有输入守卫通过、前序 GetState 返回空字符串且错误为 nil、业务写入返回 nil。标记写入返回错误时，辅助函数仍向调用者返回 nil。此处仅核对源码返回值，链上状态未验证。"
			}
			f.ID = FindingID(f)
			if !seen[f.ID] {
				out = append(out, f)
				seen[f.ID] = true
			}
		}
	}
	return out
}

// Narrow contradictions against regenerated operation facts. Other prose still
// requires review; matching these controls is not general language verification.
func nestedSDKQualityChecks(s Snapshot, c BusinessCheck, d BusinessDecision) ([]BusinessQualityWitness227, []string) {
	if c.ToolVersion != nestedReplayVersion || c.Delegation == nil || d.Disposition == "unresolved" || !delegatedReplayCanonical(s, c) {
		return nil, nil
	}
	p := c.Delegation
	discarded := false
	for _, op := range p.Operations {
		discarded = discarded || op.ErrorFlow == "DISCARDED_THEN_NIL"
	}
	payloads := []string{}
	for name, key := range p.Inputs {
		if key != p.IdentifierKey {
			payloads = append(payloads, regexp.QuoteMeta(name))
		}
	}
	for name, key := range p.Aliases {
		if key != p.IdentifierKey {
			payloads = append(payloads, regexp.QuoteMeta(name))
		}
	}
	sort.Strings(payloads)
	type rule struct {
		code    string
		pattern *regexp.Regexp
	}
	const propagationContradiction = "BUSINESS_NESTED_SDK_ERROR_PROPAGATION_CONTRADICTION"
	rules := []rule{}
	if discarded {
		rules = append(rules, rule{propagationContradiction, regexp.MustCompile(`(?:所有|全部)(?:SDK|状态|读写|写入)?(?:调用)?(?:的)?错误(?:都|均|全部)?(?:已经|已被|被|已)?(?:检查|处理|传播)`)})
	}
	if len(payloads) > 0 {
		rules = append(rules, rule{"BUSINESS_NESTED_EMPTY_PAYLOAD_RESTRICTION", regexp.MustCompile(`(?i)(?:` + strings.Join(payloads, "|") + `)[ \t]*(?:为|是)?空(?:字符串|串|值)?(?:时)?[^。；;\n]{0,12}(?:必须|应当|应该|需要|直接)(?:返回错误|拒绝)`)})
	}
	witnesses, checks := nestedBusinessProseChecks(s, c, d)
	for _, field := range []struct{ name, text string }{{"basis", d.Basis}, {"preconditions", d.Preconditions}, {"suggestion", d.Suggestion}} {
		if len(field.text) > 7200 {
			continue
		}
		for _, rule := range rules {
			for _, loc := range rule.pattern.FindAllStringIndex(field.text, -1) {
				if !assertedBusinessSpan227(field.text, loc[0], loc[1]) {
					continue
				}
				prefix := afterBoundary215(field.text[:loc[0]], "。；;\n，,")
				// A directive to preserve existing checks does not assert that
				// every operation currently propagates its own SDK error.
				if rule.code == propagationContradiction && field.name == "suggestion" &&
					sdkErrorPreservationDirective.MatchString(strings.TrimSpace(prefix)) &&
					!sdkErrorAlreadyPropagated.MatchString(field.text[loc[0]:loc[1]]) {
					continue
				}
				denial := regexp.MustCompile(`(?:并非|并不是|不是|不能说|不应声称)$`).FindStringIndex(prefix)
				if denial != nil && !criticismNegated215(prefix[:denial[0]]) {
					continue
				}
				witnesses = append(witnesses, BusinessQualityWitness227{Policy: nestedReplayVersion, SourceDigest: s.Digest, CheckID: c.ID, Field: field.name, TextDigest: Hash([]byte(field.text)), Start: loc[0], End: loc[1], Quote: field.text[loc[0]:loc[1]], Code: rule.code, Evidence: p.Evidence, Scope: nestedReplayScope})
				checks = append(checks, rule.code+":"+field.name)
			}
		}
	}
	return witnesses, checks
}

func nestedCheckedWrite(stmt ast.Stmt, f factFunction, x *flowIndex211, env map[*ast.Object]delegationValue) (*NestedSDKOperation, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init == nil {
		return nil, false
	}
	a, call, ok := replayAssignedCallR04(g.Init, 1)
	if !ok {
		return nil, false
	}
	er, ok := replayAssignedIDR04(a, 0)
	if !ok || !replayErrorGuardR04(g, f.unit, er) {
		return nil, false
	}
	op, ok := nestedSDKCall(x, f, call, env, "PutState", map[*ast.FuncDecl]bool{f.decl: true}, 0)
	if ok {
		op.Evidence = append(op.Evidence, f.unit.evidence(g))
	}
	return op, ok
}

func nestedEmptyIdentifierGuard(stmt ast.Stmt, f factFunction, env map[*ast.Object]delegationValue, key string) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil {
		return false
	}
	c, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || c.Op != token.EQL {
		return false
	}
	v, ok := nestedValue(c.X, env)
	empty, eok := literalString(c.Y)
	if !ok || v.Kind != "string" || v.Value != key || !eok || empty != "" {
		return false
	}
	df := f
	df.decl = &ast.FuncDecl{Type: f.decl.Type, Body: g.Body}
	return delegationErrorLiteral(df)
}
