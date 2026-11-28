package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

type sourceFieldAdder242 func(string, string, string, string, interface{})

func sourceOwner242(s Snapshot, f Finding) (factFunction, bool) {
	x := s.sdkPathIndex222
	if x == nil || x.digest != s.Digest {
		return factFunction{}, false
	}
	var owner *factFunction
	for i, fn := range x.functions {
		e := fn.unit.evidence(fn.decl)
		if e.File == f.Evidence.File && e.Start <= f.Evidence.Start && f.Evidence.End <= e.End {
			if owner != nil {
				return factFunction{}, false
			}
			v := x.functions[i]
			owner = &v
		}
	}
	if owner == nil {
		return factFunction{}, false
	}
	return *owner, true
}
func sourceNumericSDKFields242(s Snapshot, f Finding, add sourceFieldAdder242) {
	d := successDependency240(s, f)
	if d == nil {
		return
	}
	var selected *NumericTrace
	for _, n := range factsFor(s).Numeric {
		if !n.RangeBeforeNarrow && factOverlaps(n.Evidence, f.Evidence) && ValidateEvidence(s, n.Evidence) == nil {
			if selected != nil {
				return
			}
			copy := n
			selected = &copy
		}
	}
	if selected == nil {
		return
	}
	n := *selected
	// Recompute source examples; no model input, label or SDK observation is trusted.
	input, converted := "", ""
	for _, sample := range n.Cases {
		v, e := strconv.ParseInt(sample.Input, 10, n.ParseBits)
		actual := n.evaluate(sample.Input)
		if e == nil && actual.Parsed && actual.Passes && (v < n.Min || v > n.Max) {
			input, converted = sample.Input, actual.Converted
			break
		}
	}
	if input == "" {
		return
	}
	text := fmt.Sprintf("程序核对的局部源码前提：仅解释进入%s后且各前置调用正常完成的路径；ParseInt按源码%d位有符号解析成功，随后%d位有符号窄化结果通过源码[%d,%d]检查。原解析值超出该区间仍可能通过，例如输入%s得到%s；这是重算的源码算术见证，不是已执行的交易。若断言所示Success响应，还要求%s返回error == nil（调用位置%s:%d）以通过错误拒绝分支。这里只证明该源码响应的必要条件；SDK状态效果与部署提交语义须另行核验，没有执行合约或建议补丁。", n.Function, n.ParseBits, n.Bits, n.Min, n.Max, input, converted, d.SDKMethod, d.WriteEvidence.File, d.WriteEvidence.StartLine)
	proof := map[string]interface{}{"numeric": n, "sdk_response_path": d}
	add("preconditions", "numeric_source_response", text, "Source numeric parse/narrow/guard witness and checked SDK nil-error prerequisite for the shown Success; no actual ledger-application necessity claim.", proof)
	basis := fmt.Sprintf("HOST源码事实：%s的%d位解析之后先窄化为%d位，再检查[%d,%d]；输入%s的实际重算结果为%s并通过此局部检查。%s的nil错误仅绑定所示源码Success路径。业务影响、真实SDK效果与补丁执行仍未验证。", n.Function, n.ParseBits, n.Bits, n.Min, n.Max, input, converted, d.SDKMethod)
	add("basis", "numeric_source_response", basis, "HOST local arithmetic and source-response facts, keeping application/commit separate.", proof)
}
func ignoredSDKCall242(stmt ast.Stmt, u *factUnit, ref SDKReference) (*ast.CallExpr, bool) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil, false
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	if !ok || id.Name != "_" {
		return nil, false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() {
		return nil, false
	}
	method := sdkCallName(c, u.imports)
	arity := 3
	if method == "PutStateFromKey" {
		arity = 2
	}
	if method != "PutState" && method != "PutStateByte" && method != "PutStateFromKey" || len(c.Args) != arity || ref.Methods[method] == "" {
		return nil, false
	}
	return c, true
}
func sourceDiscardedLoopFields242(s Snapshot, f Finding, add sourceFieldAdder242) {
	fn, ok := sourceOwner242(s, f)
	if !ok || !responseType222(fn) || fn.decl.Recv != nil || len(fn.decl.Body.List) != 2 {
		return
	}
	param, ok := stringParameter211(fn.decl)
	if !ok {
		return
	}
	loop, ok := fn.decl.Body.List[0].(*ast.RangeStmt)
	if !ok || loop.Tok != token.DEFINE || len(loop.Body.List) != 1 {
		return
	}
	split, ok := loop.X.(*ast.CallExpr)
	if !ok || split.Ellipsis.IsValid() || len(split.Args) != 2 || !packageCall211(split, fn.unit, "strings", "Split") || !sameID211(split.Args[0], param) {
		return
	}
	delimiter, ok := literalString(split.Args[1])
	if !ok || delimiter == "" || len(delimiter) > 128 {
		return
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return
	}
	write, ok := ignoredSDKCall242(loop.Body.List[0], fn.unit, ref)
	if !ok || !factOverlaps(fn.unit.evidence(write), f.Evidence) {
		return
	}
	if _, ok := successCall218(fn.decl.Body.List[1], fn.unit); !ok {
		return
	}
	method := sdkCallName(write, fn.unit.imports)
	proof := map[string]interface{}{"function": fn.unit.evidence(fn.decl), "loop": fn.unit.evidence(loop), "discarded_write": fn.unit.evidence(write), "success": fn.unit.evidence(fn.decl.Body.List[1]), "sdk_status": ref.Status, "sdk_sha": ref.InterfaceSHA}
	text := fmt.Sprintf("HOST源码控制流事实：%s在strings.Split的逐项循环中以空白标识符丢弃%s返回的error；该处没有依据这个返回错误进行分支。假设相关调用正常返回且循环正常完成，控制流可继续到%s:%d所示Success响应，即使某次调用返回非nil错误，该错误也未在这条源码路径中被传播。该结论针对错误处理和源码响应；不能据此判定SDK是否应用了该次写入、最终账本内容或提交/回滚，没有执行上传源码或建议补丁。", fn.decl.Name.Name, method, fn.unit.file.Path, fn.unit.evidence(fn.decl.Body.List[1]).StartLine)
	add("reason", "discarded_loop_error_control", text, "Discarded SDK error plus normal-loop-completion Success control path; explicitly no state nonapplication inference.", proof)
	add("basis", "discarded_loop_error_control", text, "HOST local control-flow rationale; no SDK error-to-ledger-effect implication.", proof)
}

type relocationContext242 struct {
	Helper, Caller            factFunction
	Write, Read, Call, Reject Evidence
}

func tupleStringError242(fn *ast.FuncDecl) bool {
	r := fn.Type.Results
	if r == nil || len(r.List) != 2 {
		return false
	}
	for i, name := range []string{"string", "error"} {
		v, ok := r.List[i].Type.(*ast.Ident)
		if !ok || v.Name != name || v.Obj != nil || len(r.List[i].Names) != 0 {
			return false
		}
	}
	return true
}
func relocationSource242(s Snapshot, f Finding) *relocationContext242 {
	helper, ok := sourceOwner242(s, f)
	if !ok || helper.decl.Recv != nil || !tupleStringError242(helper.decl) || len(helper.decl.Body.List) != 2 {
		return nil
	}
	param, ok := stringParameter211(helper.decl)
	if !ok {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return nil
	}
	write, ok := ignoredSDKCall242(helper.decl.Body.List[0], helper.unit, ref)
	if !ok || !factOverlaps(helper.unit.evidence(write), f.Evidence) {
		return nil
	}
	tail, ok := helper.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(tail.Results) != 1 {
		return nil
	}
	read, ok := tail.Results[0].(*ast.CallExpr)
	if !ok || sdkCallName(read, helper.unit.imports) != "GetState" || len(read.Args) != 2 || read.Ellipsis.IsValid() || !sameID211(read.Args[1], param) {
		return nil
	}
	var chosen *relocationContext242
	for _, caller := range s.sdkPathIndex222.functions {
		if !responseType222(caller) || !pathBody222(caller) || len(caller.decl.Body.List) < 4 {
			continue
		}
		body := caller.decl.Body.List
		a, ok := body[0].(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
			continue
		}
		used, uok := a.Lhs[0].(*ast.Ident)
		errid, eok := a.Lhs[1].(*ast.Ident)
		call, cok := a.Rhs[0].(*ast.CallExpr)
		if !uok || !eok || !cok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
			continue
		}
		callee, ok := s.sdkPathIndex222.callee(call, caller.unit)
		if !ok || callee.decl != helper.decl || !errorReject(body[1], errid, caller.unit.imports) {
			continue
		}
		g, ok := body[2].(*ast.IfStmt)
		if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
			continue
		}
		b, ok := g.Cond.(*ast.BinaryExpr)
		if !ok || b.Op != token.NEQ || !sameID211(b.X, used) {
			continue
		}
		lit, ok := literalString(b.Y)
		if !ok || lit != "" {
			continue
		}
		ret, ok := g.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			continue
		}
		reject, ok := ret.Results[0].(*ast.CallExpr)
		if !ok || !packageCall211(reject, caller.unit, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error") {
			continue
		}
		if chosen != nil {
			return nil
		}
		chosen = &relocationContext242{helper, caller, helper.unit.evidence(write), helper.unit.evidence(read), caller.unit.evidence(call), caller.unit.evidence(g)}
	}
	return chosen
}
func sourceReadBeforeGuardFields242(s Snapshot, f Finding, add sourceFieldAdder242) {
	p := relocationSource242(s, f)
	if p == nil {
		return
	}
	h, c := p.Helper.decl.Name.Name, p.Caller.decl.Name.Name
	text := fmt.Sprintf("HOST按源码给出的主修复方向：若按当前已声明的重复拒绝前不执行状态写入要求处理，优先移除%s内位于读取之前的额外%s调用，使其只执行原有GetState并转交(string,error)，保留读取错误传播。%s现有调用位置在%s的重复拒绝判断之前，不能把仅在旧位置补上错误返回当作已经迁移了写入。%s实际返回单个Response，%s返回两个值；双返回值示例不能直接移植到这个Response函数。若业务确需保留额外写入，须单独明确拒绝判断之后的位置和该函数原有SDK错误响应方式，保留后续每项读写错误处理及receipt/value语义；该迁移仍需独立设计、编译和回归验证，当前没有执行建议补丁。", h, sdkMethodFromEvidence242(p.Write), h, c, c, h)
	add("suggestion", "read_before_guard_advice", text, fmt.Sprintf("Source signature/order plan: %s returns (string,error), %s returns one Response; helper call precedes rejection. Primary removal preserves read/error semantics, optional relocation is not compiled/approved.", h, c), p)
}
func sdkMethodFromEvidence242(e Evidence) string {
	if strings.Contains(e.Quote, "PutStateFromKey") {
		return "PutStateFromKey"
	}
	if strings.Contains(e.Quote, "PutStateByte") {
		return "PutStateByte"
	}
	return "PutState"
}
