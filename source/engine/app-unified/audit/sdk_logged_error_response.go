package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const sdkLogResponseConditionMissing = "STATE_LOGGED_ERROR_RESPONSE_CONDITION_UNSPECIFIED"
const sdkLoggedErrorApplicationUnproved = "STATE_LOGGED_ERROR_APPLICATION_UNPROVEN"

type loggedStateErrorPath struct {
	Method                            string
	Write, Guard, Error, Log, Success Evidence
}

func bindLoggedStateError(s Snapshot, f Finding) *loggedStateErrorPath {
	if f.Category != "CM-G04" {
		return nil
	}
	_, owner, ok := semanticOwner218(s, f)
	if !ok || !responseFunction218(owner) {
		return nil
	}
	stmts := owner.decl.Body.List
	if len(stmts) < 2 || len(stmts) > 3 {
		return nil
	}
	guard, ok := stmts[len(stmts)-2].(*ast.IfStmt)
	if !ok || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	var init ast.Stmt
	if len(stmts) == 2 {
		init = guard.Init
	} else if guard.Init == nil {
		init = stmts[0]
	}
	assign, ok := init.(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil
	}
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || id.Obj == nil || id.Obj.Decl != assign {
		return nil
	}
	condition, ok := unparen217(guard.Cond).(*ast.BinaryExpr)
	if !ok || condition.Op != token.NEQ || !sameID211(unparen217(condition.X), id) {
		return nil
	}
	nilID, ok := unparen217(condition.Y).(*ast.Ident)
	if !ok || nilID.Name != "nil" || nilID.Obj != nil {
		return nil
	}
	write, ok := unparen217(assign.Rhs[0]).(*ast.CallExpr)
	if !ok || write.Ellipsis.IsValid() {
		return nil
	}
	method := sdkCallName(write, owner.unit.imports)
	ref := sdkReference(s)
	arity := 3
	if method == "PutStateFromKey" {
		arity = 2
	}
	if (method != "PutState" && method != "PutStateByte" && method != "PutStateFromKey") || len(write.Args) != arity || ref.Methods[method] == "" {
		return nil
	}
	logStmt, ok := guard.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return nil
	}
	log, ok := logStmt.X.(*ast.CallExpr)
	if !ok || sdkCallName(log, owner.unit.imports) != "Log" || len(log.Args) != 1 || log.Ellipsis.IsValid() {
		return nil
	}
	errCall, ok := unparen217(log.Args[0]).(*ast.CallExpr)
	if !ok || len(errCall.Args) != 0 || errCall.Ellipsis.IsValid() {
		return nil
	}
	errSelector, ok := errCall.Fun.(*ast.SelectorExpr)
	if !ok || errSelector.Sel.Name != "Error" || !sameID211(unparen217(errSelector.X), id) {
		return nil
	}
	success, ok := successCall218(stmts[len(stmts)-1], owner.unit)
	if !ok {
		return nil
	}
	e := owner.unit.evidence
	return &loggedStateErrorPath{method, e(write), e(guard.Cond), e(errCall), e(log), e(success)}
}

var guaranteedLoggedSuccess = regexp.MustCompile(`(?:无条件|必然)(?:会|仍)?(?:直接|继续)?返回[^。；;\n]{0,20}(?:Success|成功响应)|仍(?:然)?(?:会)?(?:执行|运行)(?:到|至)?[^。；;\n]{0,35}(?:Success|成功响应)`)
var loggedNoApplication = regexp.MustCompile(`(?:持久化|状态应用)(?:未|没有)(?:能)?成功|没有(?:实际)?应用状态|已确认(?:状态|写入)未生效`)

func loggedStateErrorFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}}
	var result []RepairFieldFailure
	bound := false
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		for _, check := range []struct {
			pattern *regexp.Regexp
			code    string
		}{{guaranteedLoggedSuccess, sdkLogResponseConditionMissing}, {loggedNoApplication, sdkLoggedErrorApplicationUnproved}} {
			for _, match := range check.pattern.FindAllStringIndex(field.text, 12) {
				prefix := afterBoundary215(field.text[:match[0]], "。；;\n，,")
				qualified := check.code == sdkLogResponseConditionMissing && strings.Contains(prefix, "Log") &&
					strings.Contains(prefix, "Error()") && (strings.Contains(prefix, "正常返回") || strings.Contains(prefix, "正常完成"))
				if qualified || !sourceConditionOccurrence218(field.text, match[0], match[1]) || immediateNegation207(prefix) ||
					scopedSDKApplicationUncertainty222(prefix) {
					continue
				}
				if !bound {
					if bindLoggedStateError(s, f) == nil {
						return nil
					}
					bound = true
				}
				result = append(result, RepairFieldFailure{Field: field.name, Check: check.code, Text: field.text})
				break
			}
		}
	}
	return result
}

func sourceLoggedErrorFields(s Snapshot, f Finding, add sourceFieldAdder242) {
	p := bindLoggedStateError(s, f)
	if p == nil {
		return
	}
	text := fmt.Sprintf("%s 在 %s:%d 调用 SDK。返回非 nil 错误时，源码先求值该错误的 Error()，再调用 Log 记录它。假设 Error()、Log 及响应构造均正常返回，这条分支会继续到 %s:%d 的 Success 响应，没有把 SDK 错误返回给调用方。该证据只说明源码的错误传播；实际状态应用与链上提交结果均待核验。", p.Method, p.Write.File, p.Write.StartLine, p.Success.File, p.Success.StartLine)
	add("reason", "logged_sdk_error_response", text, "Local error, message evaluation, logging and response control-flow evidence.", p)
	add("basis", "logged_sdk_error_response", text, "Local error propagation evidence without an assertion of a ledger effect.", p)
	add("preconditions", "logged_sdk_error_response", "进入所示函数且该 SDK 写调用正常返回非 nil 错误。错误的 Error() 求值、Log 调用及 Success 响应构造均正常返回时，源码可向调用方返回成功响应，没有转发该错误。链上状态效果需要另外核验。", "Necessary assumptions for continuation through the logged error path.", p)
}
