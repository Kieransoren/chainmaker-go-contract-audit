package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

const clockDivergenceUnproved = "SOURCE_CLOCK_DIVERGENCE_NOT_NECESSARY"
const readSuccessNeedsWrite = "SOURCE_READ_ERROR_SUCCESS_REQUIRES_LATER_WRITE_NIL"

var clockDivergenceClaim = regexp.MustCompile(`(?:本地(?:时钟|时间)(?:值)?(?:在)?(?:不同|各)节点(?:上|之间)?(?:一定|必然|总是|都会)?(?:不一致|不同)|(?:不同|各)节点(?:在)?(?:执行(?:同一|同笔|相同)(?:笔)?交易(?:时)?)?(?:必然|一定|总是|都会|会|将)?(?:得到|产生|返回)(?:不同(?:的)?(?:结果|值|状态|响应)|不一致(?:的)?(?:结果|值|状态|响应))|(?:不同|各)节点(?:的)?(?:执行|返回|状态|响应|计算)?(?:结果|值|状态|响应)(?:一定|必然|总是|都会|会|将)?(?:不一致|不同))`)
var scopedClockQualifier = regexp.MustCompile(`(?:可能|未必|不一定|不保证|不(?:能证明|能断言|意味着)|并非必然|并不总是)[^，,。；;\n]{0,12}$`)
var differingClockCondition = regexp.MustCompile(`(?:如果|若|当)[^。；;\n]{0,38}(?:时钟|本地时间|时间戳|时间字符串)(?:(?:的)?值)?(?:不同|不一致|有差异)(?:时)?[，, ]*(?:则|那么)?[ \t]*$`)
var sourceSuccessClaim = regexp.MustCompile(`(?:返回|到达|进入|走到|继续到达|走向)[ \t]*(?:` + "`?" + `(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success` + "`?" + `|成功(?:响应|返回)|源码成功响应)|(?:到达|执行|走到)[ \t]*PutState[ \t]*(?:与|和|并)[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*\.)?Success|(?:向调用(?:方|者)|向外部)[ \t]*(?:报告|返回)[ \t]*成功`)
var sourceSuccessHedge = regexp.MustCompile(`(?:未必|不一定|无法|不能|尚未|不会|不能保证|并非必然|并不一定|无法证明|不意味着|不代表)[^，,。；;\n]{0,14}$`)

func clockNowReference(x *flowIndex211, unit *factUnit, expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Now" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && x.names[pkg.Name] == 0 && unit.imports[pkg.Name] == "time"
}

func stableClockParameter(owner factFunction, parameter *ast.Ident) bool {
	stable := true
	ast.Inspect(owner.decl.Body, func(node ast.Node) bool {
		var targets []ast.Expr
		switch stmt := node.(type) {
		case *ast.AssignStmt:
			targets = stmt.Lhs
		case *ast.RangeStmt:
			targets = []ast.Expr{stmt.Key, stmt.Value}
		case *ast.UnaryExpr:
			if stmt.Op == token.AND {
				targets = []ast.Expr{stmt.X}
			}
		}
		for _, value := range targets {
			if sameID211(value, parameter) {
				stable = false
			}
		}
		return stable
	})
	return stable
}

func clockSourceReferences(s Snapshot, f Finding) []Evidence {
	x, owner, ok := semanticOwner218(s, f)
	if !ok || x.unsafe || owner.decl.Type.Params == nil {
		return nil
	}
	var direct *Evidence
	callbacks := map[*ast.Object]Evidence{}
	ast.Inspect(owner.decl.Body, func(node ast.Node) bool {
		if _, closure := node.(*ast.FuncLit); closure {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 || call.Ellipsis.IsValid() {
			return true
		}
		e := owner.unit.evidence(call)
		if !factOverlaps(e, f.Evidence) {
			return true
		}
		if clockNowReference(x, owner.unit, call.Fun) {
			direct = &e
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Obj != nil {
			callbacks[id.Obj] = e
		}
		return true
	})
	if direct != nil && ValidateEvidence(s, *direct) == nil {
		return []Evidence{f.Evidence, *direct}
	}
	if len(callbacks) == 0 {
		return nil
	}
	params := []*ast.Ident{}
	clockParams := map[*ast.Object]bool{}
	for _, field := range owner.decl.Type.Params.List {
		params = append(params, field.Names...)
		fn, ok := field.Type.(*ast.FuncType)
		if !ok || fn.Params == nil || len(fn.Params.List) != 0 || fn.Results == nil || len(fn.Results.List) != 1 {
			continue
		}
		result, ok := fn.Results.List[0].Type.(*ast.SelectorExpr)
		if !ok || result.Sel.Name != "Time" {
			continue
		}
		pkg, ok := result.X.(*ast.Ident)
		if !ok || pkg.Obj != nil || owner.unit.imports[pkg.Name] != "time" {
			continue
		}
		for _, p := range field.Names {
			clockParams[p.Obj] = stableClockParameter(owner, p)
		}
	}
	for _, caller := range x.ordered {
		if sourceDirectoryR04(caller.unit.file.Path) != sourceDirectoryR04(owner.unit.file.Path) {
			continue
		}
		var refs []Evidence
		ast.Inspect(caller.decl.Body, func(node ast.Node) bool {
			if _, closure := node.(*ast.FuncLit); closure {
				return false
			}
			call, ok := node.(*ast.CallExpr)
			if len(refs) != 0 || !ok || len(call.Args) != len(params) || call.Ellipsis.IsValid() {
				return len(refs) == 0
			}
			target, ok := adviceSourceCallee(x, call, caller.unit)
			if !ok || target.decl != owner.decl {
				return true
			}
			for i, p := range params {
				e, bound := callbacks[p.Obj]
				if bound && clockParams[p.Obj] && clockNowReference(x, caller.unit, call.Args[i]) {
					origin := caller.unit.evidence(call.Args[i])
					if ValidateEvidence(s, origin) == nil && ValidateEvidence(s, e) == nil {
						refs = []Evidence{f.Evidence, e, origin}
						return false
					}
				}
			}
			return true
		})
		if len(refs) != 0 {
			return refs
		}
	}
	return nil
}

func clockDivergenceWitnesses(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	if f.Category != "CM-G01" || !s.runtimeAssertions214 {
		return nil
	}
	var out []SemanticGuardWitness218
	var refs []Evidence
	for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
		if len(v.text) > 8192 {
			continue
		}
		for _, m := range clockDivergenceClaim.FindAllStringIndex(v.text, 12) {
			before := afterBoundary215(v.text[:m[0]], "。；;\n")
			if scopedClockQualifier.MatchString(before) || differingClockCondition.MatchString(before) ||
				!sourceConditionOccurrence218(v.text, m[0], m[1]) {
				continue
			}
			if refs == nil {
				refs = clockSourceReferences(s, f)
				if len(refs) == 0 {
					return nil
				}
			}
			out = append(out, semanticWitness218(s, v.field, v.text, m[0], m[1], clockDivergenceUnproved, refs,
				"The bound local clock has no source-proved cross-node inequality. State that outputs may differ if the relevant clock-derived values differ; preserve the source trigger and separate SDK results, ledger commit and actual node observations."))
		}
	}
	return out
}

func discardedReadCall(x *flowIndex211, caller factFunction, call *ast.CallExpr) bool {
	if call.Ellipsis.IsValid() {
		return false
	}
	method := sdkCallName(call, caller.unit.imports)
	if len(call.Args) == 2 && (method == "GetState" || method == "GetStateByte") {
		return true
	}
	helper, ok := adviceSourceCallee(x, call, caller.unit)
	if !ok || len(helper.decl.Body.List) != 1 ||
		sourceDirectoryR04(helper.unit.file.Path) != sourceDirectoryR04(caller.unit.file.Path) {
		return false
	}
	returned, ok := delegationReturn(helper)
	if !ok {
		return false
	}
	method = sdkCallName(returned, helper.unit.imports)
	return len(returned.Args) == 2 && (method == "GetState" || method == "GetStateByte")
}

func readDiscardWriteGuard(s Snapshot, f Finding) *SDKGuardProof218 {
	x, owner, ok := semanticOwner218(s, f)
	if !ok || x.unsafe || !delegationSDKStable(x) || !errorOnlyPrefix240(owner) {
		return nil
	}
	write, guard, success, ok := localSDKGuard222(owner)
	if !ok {
		return nil
	}
	method := sdkCallName(write, owner.unit.imports)
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || ref.Methods[method] == "" || !uniqueReachableSDKMethod218(x, owner, method) {
		return nil
	}
	for _, stmt := range owner.decl.Body.List {
		if stmt.Pos() >= guard.Pos() {
			break
		}
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE && a.Tok != token.ASSIGN || len(a.Lhs) != 2 || len(a.Rhs) != 1 ||
			!factOverlaps(owner.unit.evidence(a), f.Evidence) {
			continue
		}
		ignored, ok := a.Lhs[1].(*ast.Ident)
		if !ok || ignored.Name != "_" {
			continue
		}
		call, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok || !discardedReadCall(x, owner, call) {
			continue
		}
		p := &SDKGuardProof218{SourceDigest: s.Digest, Function: owner.decl.Name.Name, Method: method,
			SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, FunctionEvidence: owner.unit.evidence(owner.decl),
			Call: owner.unit.evidence(write), Guard: owner.unit.evidence(guard), Success: owner.unit.evidence(success),
			Required: "The later checked write must return nil to reach this source Success after the ignored read error.",
			Scope:    "Local control-flow necessity only, independent of actual write application or chain commit."}
		for alias, path := range owner.unit.imports {
			if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				p.Aliases = append(p.Aliases, alias)
			}
		}
		sort.Strings(p.Aliases)
		for _, e := range []Evidence{p.FunctionEvidence, p.Call, p.Guard, p.Success} {
			if ValidateEvidence(s, e) != nil {
				return nil
			}
		}
		p.ID = "sg_" + Hash(JSON(p))[:32]
		return p
	}
	return nil
}

func specifiesLaterWriteSuccess(text string, proof SDKGuardProof218) bool {
	normalized, ok := normalizedSDKProse218(text, proof)
	if !ok {
		return false
	}
	yes, denied := sourceSDKSuccessLegacy216(normalized, SourceSDKDependency216{SDKMethod: proof.Method, SDKAliases: proof.Aliases})
	return yes && !denied
}

func readSuccessConditionWitnesses(s Snapshot, f Finding, basis string) []SemanticGuardWitness218 {
	if f.Category != "CM-G04" || !s.successConditions240 {
		return nil
	}
	var p *SDKGuardProof218
	var out []SemanticGuardWitness218
	for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(v.text) > 8192 {
			continue
		}
		for _, m := range sourceSuccessClaim.FindAllStringIndex(v.text, 12) {
			before := afterBoundary215(v.text[:m[0]], "。；;\n")
			if sourceSuccessHedge.MatchString(before) || !sourceConditionOccurrence218(v.text, m[0], m[1]) {
				continue
			}
			if p == nil {
				p = readDiscardWriteGuard(s, f)
				if p == nil || specifiesLaterWriteSuccess(f.Preconditions, *p) {
					return nil
				}
			}
			if specifiesLaterWriteSuccess(before, *p) ||
				v.field == "basis" && correctsQuotedReadOutcome(v.text, m[0], m[1], *p) {
				continue
			}
			w := semanticWitness218(s, v.field, v.text, m[0], m[1], readSuccessNeedsWrite,
				[]Evidence{f.Evidence, p.Call, p.Guard, p.Success},
				"An ignored read error only permits the later write attempt. Specify the checked write's nil error before claiming source Success, or limit the claim to reaching that write. Source Success does not prove ledger application or commit.")
			w.SDKGuard = p
			out = append(out, w)
		}
	}
	return out
}

// Treat a quoted prior claim in reviewer rationale as a correction only when
// the immediately following clause supplies the source-bound write condition.
var priorReadOutcomeQuote = regexp.MustCompile(`(?:原(?:始)?|先前|上一版)[ \t]*(?:reason|理由|说明|解释|描述|结论|表述)(?:中)?[ \t]*(?:声称|写道|写成|表述为|称)[^。；;\n“”"]{0,48}$`)
var readOutcomeCorrectionLead = regexp.MustCompile(`^(?:这(?:还)?需要|但|实际(?:上)?|正确(?:的)?(?:条件|表述))`)

var readOutcomeExplicitDispute = regexp.MustCompile(`^(?:这(?:一)?|该)(?:表述|断言|说法|结论)(?:不准确|不成立|不正确|错误|与源码不符)`)

func correctsQuotedReadOutcome(text string, start, end int, proof SDKGuardProof218) bool {
	before, after := text[:start], text[end:]
	for _, quote := range [][2]string{{"“", "”"}, {"\"", "\""}, {"「", "」"}} {
		if !strings.HasSuffix(before, quote[0]) || !strings.HasPrefix(after, quote[1]) {
			continue
		}
		prior := afterBoundary215(strings.TrimSuffix(before, quote[0]), "。；;\n")
		if !priorReadOutcomeQuote.MatchString(prior) {
			return false
		}
		sentence := strings.TrimLeft(strings.TrimPrefix(after, quote[1]), " \t,，:：")
		if stop := strings.IndexAny(sentence, "。\n"); stop >= 0 {
			sentence = sentence[:stop]
		}
		if len(sentence) > 768 {
			return false
		}
		first, rest, _ := strings.Cut(strings.ReplaceAll(sentence, "；", ";"), ";")
		if readOutcomeCorrectionLead.MatchString(first) && specifiesLaterWriteSuccess(first, proof) {
			return true
		}
		if !readOutcomeExplicitDispute.MatchString(first) {
			return false
		}
		// The next clause can carry the correction when the reviewer first
		// explains the write-attempt path. A following sentence is independent.
		next, _, _ := strings.Cut(rest, ";")
		return (strings.Contains(first, proof.Method) && specifiesLaterWriteSuccess(first, proof)) ||
			(strings.Contains(next, proof.Method) && specifiesLaterWriteSuccess(next, proof))
	}
	return false
}
