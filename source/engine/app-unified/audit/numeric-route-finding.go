package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// Supply a source candidate independently of model discovery. The bounded
// route proves which declared input and state value use this conversion.
// It does not establish an SDK response, ledger outcome, or tested repair.
type unsignedRouteProof struct {
	finding             Finding
	write               Evidence
	writeErrorDiscarded bool
}

func unsignedRouteFindings(s Snapshot) []Finding {
	var findings []Finding
	for _, route := range unsignedRouteProofs(s) {
		findings = append(findings, route.finding)
	}
	return findings
}

func unsignedRouteForFinding(s Snapshot, f Finding) *unsignedRouteProof {
	for _, route := range unsignedRouteProofs(s) {
		if route.finding.Function == f.Function && factOverlaps(route.finding.Evidence, f.Evidence) {
			return &route
		}
	}
	return nil
}

func unsignedRouteProofs(s Snapshot) []unsignedRouteProof {
	if !s.claimScope220 || len(s.Policy.Numeric) == 0 || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	x := indexFlows211(s)
	if x == nil || x.unsafe || !x.strictBindings || !delegationSDKStable(x) || x.names["uint64"] != 0 {
		return nil
	}
	var routes []unsignedRouteProof
	for _, caller := range x.ordered {
		parameter, args := numericRouteArgs(caller)
		if parameter == nil {
			continue
		}
		if _, _, _, bound := delegationArgumentRoute(x, caller); !bound {
			continue
		}
		assignment, ok := caller.decl.Body.List[0].(*ast.AssignStmt)
		if !ok || assignment.Tok != token.DEFINE || len(assignment.Lhs) != 2 || len(assignment.Rhs) != 1 {
			continue
		}
		v, _ := assignment.Lhs[0].(*ast.Ident)
		errID, _ := assignment.Lhs[1].(*ast.Ident)
		guard, guarded := caller.decl.Body.List[1].(*ast.IfStmt)
		call, called := replayCallR04(assignment.Rhs[0], 1)
		if !called || !guarded || guard.Init != nil || !newLocalBinding212(v, assignment, parameter) ||
			!newLocalBinding212(errID, assignment, parameter) || v.Obj == errID.Obj ||
			!strictErrorGuard218(guard, errID, caller.unit) {
			continue
		}
		input, ok := delegationOrigin(call.Args[0], args)
		bounds, declared := s.Policy.Numeric[input.key]
		if !ok || input.kind != "string" || !declared {
			continue
		}
		owner, ok := adviceSourceCallee(x, call, caller.unit)
		if !ok || sourceDirectoryR04(owner.unit.file.Path) != sourceDirectoryR04(caller.unit.file.Path) ||
			len(owner.decl.Body.List) != 5 {
			continue
		}
		write, discarded := numericRouteStateSink(x, caller, v, args)
		if write.File == "" || ValidateEvidence(s, write) != nil {
			continue
		}
		f := Finding{Category: "CM-G05", Function: owner.decl.Name.Name,
			Evidence: owner.unit.evidence(owner.decl.Body.List[2])}
		proof := sourceNarrowingProof(s, f, true)
		if proof == nil || !proof.OrdinaryErrorReturn || proof.Parser != "ParseUint" ||
			!strings.HasPrefix(proof.NarrowType, "uint") || proof.sourceGuard != bounds ||
			!numericRouteReturnsNarrowedText(owner) {
			continue
		}
		// The wider unsigned parser admits more than one residue cycle. The
		// narrowed-interval check therefore cannot enforce the original interval.
		f.Title, f.Severity, f.Kind, f.Origin = "业务输入在窄化后才检查原值范围", "Medium", "HEURISTIC", "SOURCE_TOOL"
		f.Fact = "A scoped GetArgs value reaches a checked unsigned parse, narrowing, post-conversion guard, and a state-write value."
		f.Reason = fmt.Sprintf("业务策略约束原始参数 %q。源码在无符号十进制解析后先窄化，再检查窄化后的值，因而该范围检查无法完整约束原始解析值。转换后的值可沿所绑定的调用路径到达状态写入请求。", input.key)
		f.Preconditions = "调用已绑定的入口，参数解析成功，原始值超出业务区间且窄化后的值通过当前守卫。这里只核对源码传值与调用路径，未确认 SDK 返回或链上提交。"
		f.Suggestion = "在窄化前按声明区间检查原始解析值，保留解析错误处理、有效参数的原有规范化输出以及既有状态写入路径。"
		if discarded {
			f.Suggestion += "源码当前丢弃 PutState 错误。若同时修正写入错误处理，应在报告成功之前处理该错误。"
		} else {
			f.Suggestion += "保留现有的写入错误处理。"
		}
		f.Review, f.Verification = "UNREVIEWED", "UNVERIFIED"
		f.ID = FindingID(f)
		routes = append(routes, unsignedRouteProof{f, write, discarded})
	}
	return routes
}

func numericRouteArgs(caller factFunction) (*ast.Ident, map[*ast.Object]delegationValue) {
	if !responseFunction218(caller) || len(caller.decl.Body.List) != 3 {
		return nil, nil
	}
	params, kinds, ok := delegationParameters(caller)
	if !ok || len(params) != 1 || kinds[0] != "args" {
		return nil, nil
	}
	return params[0], map[*ast.Object]delegationValue{params[0].Obj: {kind: "args"}}
}

func numericRouteReturnsNarrowedText(owner factFunction) bool {
	ret, ok := owner.decl.Body.List[4].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !namedBuiltinR03(ret.Results[1], "nil") {
		return false
	}
	format, ok := replayCallR04(ret.Results[0], 2)
	if !ok || !packageCall211(format, owner.unit, "strconv", "FormatUint") {
		return false
	}
	radix, ok := numericLiteral(format.Args[1])
	cast, castOK := replayCallR04(format.Args[0], 1)
	narrowed, _ := owner.decl.Body.List[2].(*ast.AssignStmt).Lhs[0].(*ast.Ident)
	return ok && radix == 10 && castOK && namedBuiltinR03(cast.Fun, "uint64") && sameID211(cast.Args[0], narrowed)
}

func numericRouteStateSink(x *flowIndex211, caller factFunction, value *ast.Ident, args map[*ast.Object]delegationValue) (Evidence, bool) {
	ret, ok := caller.decl.Body.List[2].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return Evidence{}, false
	}
	call, ok := replayCallR04(ret.Results[0], 2)
	if !ok || !sameID211(call.Args[1], value) {
		return Evidence{}, false
	}
	key, ok := delegationOrigin(call.Args[0], args)
	sink, found := adviceSourceCallee(x, call, caller.unit)
	if !ok || key.kind != "string" || !found || !responseFunction218(sink) || len(sink.decl.Body.List) != 2 ||
		sourceDirectoryR04(sink.unit.file.Path) != sourceDirectoryR04(caller.unit.file.Path) {
		return Evidence{}, false
	}
	params, kinds, ok := delegationParameters(sink)
	if !ok || len(params) != 2 || kinds[0] != "string" || kinds[1] != "string" {
		return Evidence{}, false
	}
	var a *ast.AssignStmt
	discarded := false
	switch first := sink.decl.Body.List[0].(type) {
	case *ast.IfStmt:
		a, _ = first.Init.(*ast.AssignStmt)
		if a == nil || a.Tok != token.DEFINE || len(a.Lhs) != 1 {
			return Evidence{}, false
		}
		errID, _ := a.Lhs[0].(*ast.Ident)
		if !newLocalBinding212(errID, a, params[0]) || errID.Name == params[1].Name ||
			!strictErrorGuard218(first, errID, sink.unit) {
			return Evidence{}, false
		}
	case *ast.AssignStmt:
		a = first
		discarded = true
		if a.Tok != token.ASSIGN || len(a.Lhs) != 1 || !namedBuiltinR03(a.Lhs[0], "_") {
			return Evidence{}, false
		}
	default:
		return Evidence{}, false
	}
	if len(a.Rhs) != 1 {
		return Evidence{}, false
	}
	write, ok := replayCallR04(a.Rhs[0], 3)
	if !ok || sdkCallName(write, sink.unit.imports) != "PutState" ||
		!sameID211(write.Args[1], params[0]) || !sameID211(write.Args[2], params[1]) {
		return Evidence{}, false
	}
	return sink.unit.evidence(write), discarded
}
