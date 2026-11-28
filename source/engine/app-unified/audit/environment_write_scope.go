package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const environmentLedgerProjectionUnproved = "SOURCE_ENVIRONMENT_LEDGER_PROJECTION_UNPROVEN"

type environmentWritePath struct {
	Reader, Writer, EnvKey, InputKey, Namespace, Separator string
	Evidence                                               []Evidence
	SDKReferenceSHA                                        string
}

func readEnvironmentPrefix(c *ast.CallExpr, unit *factUnit) (*ast.CallExpr, string, bool) {
	if lit, ok := unparen217(c.Fun).(*ast.FuncLit); ok {
		// A single direct return inside a called literal. No captured value,
		// deferred work, dynamic callback, or alternate return enters this proof.
		result := lit.Type.Results
		if len(c.Args) != 0 || lit.Type.Params.NumFields() != 0 || result == nil || result.NumFields() != 1 ||
			len(result.List[0].Names) != 0 || !namedBuiltinR03(result.List[0].Type, "string") || len(lit.Body.List) != 1 {
			return nil, "", false
		}
		ret, ok := lit.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			return nil, "", false
		}
		c, ok = replayCallR04(ret.Results[0], 1)
		if !ok {
			return nil, "", false
		}
	}
	if c.Ellipsis.IsValid() || len(c.Args) != 1 || !packageCall211(c, unit, "os", "Getenv") {
		return nil, "", false
	}
	key, ok := literalString(c.Args[0])
	return c, key, ok && key != "" && len(key) <= 128
}

func environmentPrefixBranch(stmt ast.Stmt, prefix, payload *ast.Ident) (*ast.IfStmt, string, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return nil, "", false
	}
	cond, ok := unparen217(g.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !sameID211(cond.X, prefix) {
		return nil, "", false
	}
	if empty, literal := literalString(cond.Y); !literal || empty != "" {
		return nil, "", false
	}
	assign, ok := g.Body.List[0].(*ast.AssignStmt)
	if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || !sameID211(assign.Lhs[0], payload) {
		return nil, "", false
	}
	sum, ok := unparen217(assign.Rhs[0]).(*ast.BinaryExpr)
	if !ok || sum.Op != token.ADD || !sameID211(sum.Y, payload) {
		return nil, "", false
	}
	if sameID211(sum.X, prefix) {
		return g, "", true
	}
	left, ok := unparen217(sum.X).(*ast.BinaryExpr)
	if !ok || left.Op != token.ADD || !sameID211(left.X, prefix) {
		return nil, "", false
	}
	sep, ok := literalString(left.Y)
	return g, sep, ok && len(sep) <= 128
}

func boundEnvironmentWriter(x *sdkPathIndex222, owner factFunction, call *ast.CallExpr) (factFunction, []Evidence, string, bool) {
	writer, ok := x.callee(call, owner.unit)
	if !ok || path.Dir(writer.unit.file.Path) != path.Dir(owner.unit.file.Path) || writer.decl.Body == nil || len(writer.decl.Body.List) > 3 {
		return factFunction{}, nil, "", false
	}
	params, kinds, ok := delegationParameters(writer)
	if !ok || len(params) != 2 || kinds[0] != "string" || kinds[1] != "string" {
		return factFunction{}, nil, "", false
	}
	put, guard, ret, ok := localSDKGuard222(writer)
	if !ok || sdkCallName(put, writer.unit.imports) != "PutState" || !sameID211(put.Args[1], params[0]) || !sameID211(put.Args[2], params[1]) {
		return factFunction{}, nil, "", false
	}
	ns, ok := literalString(put.Args[0])
	if !ok || len(ns) > 128 {
		return factFunction{}, nil, "", false
	}
	// Exactly the write assignment, its guard and the terminal success.
	// In the three-statement spelling, the first statement must own PutState.
	if len(writer.decl.Body.List) == 3 && (guard.Init != nil || put.End() > writer.decl.Body.List[0].End()) {
		return factFunction{}, nil, "", false
	}
	success, ok := successCall218(ret, writer.unit)
	if !ok {
		return factFunction{}, nil, "", false
	}
	conversion, ok := replayCallR04(success.Args[0], 1)
	if !ok || !sameID211(conversion.Args[0], params[1]) {
		return factFunction{}, nil, "", false
	}
	bytes, ok := unparen217(conversion.Fun).(*ast.ArrayType)
	if !ok || bytes.Len != nil || !namedBuiltinR03(bytes.Elt, "byte") {
		return factFunction{}, nil, "", false
	}
	return writer, []Evidence{writer.unit.evidence(put), writer.unit.evidence(guard), writer.unit.evidence(ret)}, ns, true
}

// Reuse the pinned index and SDK error-guard proof. Only this closed string
// transport is rendered. The program and its environment are never accessed.
func environmentPayloadPath(s Snapshot, f Finding) *environmentWritePath {
	x := s.sdkPathIndex222
	if f.Category != "CM-G02" || x == nil || x.digest != s.Digest || !sourceFixPins217(s) ||
		!sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest || ValidateEvidence(s, f.Evidence) != nil ||
		x.names["string"] != 0 || x.names["byte"] != 0 || x.names["nil"] != 0 {
		return nil
	}
	var owner factFunction
	for _, candidate := range x.functions {
		span := candidate.unit.evidence(candidate.decl)
		if f.Evidence.File == span.File && span.Start <= f.Evidence.Start && f.Evidence.End <= span.End {
			if owner.decl != nil {
				return nil
			}
			owner = candidate
		}
	}
	if owner.decl == nil || owner.decl.Recv != nil || owner.decl.Body == nil || !responseType222(owner) || len(owner.decl.Body.List) != 4 {
		return nil
	}
	args, kinds, ok := delegationParameters(owner)
	if !ok || len(args) != 1 || kinds[0] != "args" {
		return nil
	}
	body := owner.decl.Body.List
	assign, readInput, ok := replayAssignedCallR04(body[0], 1)
	if !ok {
		return nil
	}
	payload, bound := replayAssignedIDR04(assign, 0)
	input, lookup := replayStringLookupR04(readInput, args[0])
	if !bound || !lookup || len(input) > 128 {
		return nil
	}
	assign, readPrefix, ok := replayAssignedCallR04(body[1], 1)
	if !ok {
		return nil
	}
	prefix, bound := replayAssignedIDR04(assign, 0)
	read, key, ok := readEnvironmentPrefix(readPrefix, owner.unit)
	if !bound || !ok || !factOverlaps(owner.unit.evidence(read), f.Evidence) {
		return nil
	}
	branch, sep, ok := environmentPrefixBranch(body[2], prefix, payload)
	ret, isReturn := body[3].(*ast.ReturnStmt)
	if !ok || !isReturn || len(ret.Results) != 1 {
		return nil
	}
	call, ok := replayCallR04(ret.Results[0], 2)
	if !ok || !sameID211(call.Args[1], payload) {
		return nil
	}
	if _, ok := replayStringLookupR04(call.Args[0], args[0]); !ok {
		return nil
	}
	ref := sdkReference(s)
	if ref.Methods["PutState"] == "" || (ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK") {
		return nil
	}
	writer, ev, ns, ok := boundEnvironmentWriter(x, owner, call)
	if !ok {
		return nil
	}
	evidence := append([]Evidence{owner.unit.evidence(readInput), owner.unit.evidence(read), owner.unit.evidence(branch), owner.unit.evidence(call)}, ev...)
	for _, span := range evidence {
		if ValidateEvidence(s, span) != nil {
			return nil
		}
	}
	return &environmentWritePath{Reader: owner.decl.Name.Name, Writer: writer.decl.Name.Name, EnvKey: key, InputKey: input,
		Namespace: ns, Separator: sep, Evidence: evidence, SDKReferenceSHA: Hash(JSON(ref))}
}

var environmentLedgerProjection = regexp.MustCompile(`写入链(?:上)?状态|不同(?:的)?账本(?:内容|状态|结果)|不一致(?:的)?账本(?:内容|状态|结果)`)

func environmentProjectionFailures(s Snapshot, f Finding, basis string, p *environmentWritePath) []RepairFieldFailure {
	if p == nil {
		return nil
	}
	var failures []RepairFieldFailure
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, m := range environmentLedgerProjection.FindAllStringIndex(field.text, 8) {
			prefix := afterBoundary215(field.text[:m[0]], "。；;\n，,")
			if scopedLedgerOutcomePrefix.MatchString(prefix) || immediateNegation207(prefix) ||
				ledgerVerificationRequirement.MatchString(strings.TrimSpace(field.text[m[1]:])) ||
				!sourceConditionOccurrence218(field.text, m[0], m[1]) || !runtimeTextAssertedForSource215(s, field.text, m[0], m[1]) {
				continue
			}
			failures = append(failures, RepairFieldFailure{Field: field.name, Check: environmentLedgerProjectionUnproved, Text: field.text[m[0]:m[1]]})
			break
		}
	}
	// Keep the conditions for the same effect in sync with its corrected
	// explanation. The template for this field describes only this source path.
	if len(failures) > 0 && failures[0].Field == "reason" && f.Preconditions != "" && len(f.Preconditions) <= 8192 {
		failures = append(failures, RepairFieldFailure{Field: "preconditions", Check: environmentLedgerProjectionUnproved, Text: f.Preconditions})
	}
	return failures
}

func sourceEnvironmentWriteFields(s Snapshot, f Finding, add func(string, string, string, string, interface{})) {
	p := environmentPayloadPath(s, f)
	if p == nil {
		return
	}
	q := strconv.Quote
	const kind = "environment_sdk_payload_path"
	boundary := "源码分析未观测真实 SDK 执行、链状态或交易提交。"
	reason := fmt.Sprintf("%s 读取执行节点的 Getenv(%s)。空值保留输入 %s，非空时把环境值和分隔符 %s 加到输入前。传给 %s 的 payload 同时用于 PutState 的写入参数和源码成功响应；后者还需要写入返回的错误为 nil。固定同一输入时，不同的有效 Getenv 返回值会改变该参数。%s", p.Reader, q(p.EnvKey), q(p.InputKey), q(p.Separator), p.Writer, boundary)
	preconditions := fmt.Sprintf("假设调用到达 %s，且相关表达式正常求值。Getenv(%s) 返回非空字符串时才会加前缀；未设置和设置为空均保留原输入。源码的单值索引在缺少 %s 时把 nil 字节切片转为空字符串。写入请求与源码成功响应须区分，只有 PutState 返回的错误为 nil 才到达该成功响应。%s", p.Reader, q(p.EnvKey), q(p.InputKey), boundary)
	basis := fmt.Sprintf("依据同一源码快照中 %s 的分支、%s 的调用参数、命名空间 %s 的 PutState 及其错误分支，可以核对本机环境到写请求参数及有条件成功响应的传递。%s", p.Reader, p.Writer, q(p.Namespace), boundary)
	add("reason", kind, reason, "Environment-dependent local payload, scoped to call arguments and the guarded source response.", p)
	add("preconditions", kind, preconditions, "Source-only branch, missing map entry behavior and checked SDK error condition.", p)
	add("basis", kind, basis, "Source-bound environment to payload path; no claim about committed ledger state.", p)
}
