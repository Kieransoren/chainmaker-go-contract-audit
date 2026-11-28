package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"strings"
)

const sumSDKConditionMissing = "SOURCE_UNSIGNED_SUM_SDK_CONDITION_UNSPECIFIED"
const sumWriteValueUnproved = "SOURCE_UNSIGNED_SUM_WRITE_VALUE_UNPROVEN"

type unsignedSumResponseProof struct {
	Width                      int64
	Max                        uint64
	LeftKey, RightKey          string
	Left, Right, Sum, Guard    Evidence
	Format, Write, WriteReject Evidence
	Success                    Evidence
}

func sumSourceDecl(stmt ast.Stmt) (*ast.Ident, ast.Expr, bool) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil, nil, false
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	return id, a.Rhs[0], ok && id.Obj != nil && id.Obj.Decl == a
}

func sumParsedInput(owner factFunction, assign, rejection ast.Stmt, args *ast.Ident) (*ast.Ident, string, int64, bool) {
	a, ok := assign.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
		return nil, "", 0, false
	}
	value, _ := a.Lhs[0].(*ast.Ident)
	id, _ := a.Lhs[1].(*ast.Ident)
	guard, ok := rejection.(*ast.IfStmt)
	if !ok || guard.Init != nil || !newLocalBinding212(value, a, args) || id == nil || !strictErrorGuard218(guard, id, owner.unit) {
		return nil, "", 0, false
	}
	parse, ok := replayCallR04(a.Rhs[0], 3)
	if !ok || !packageCall211(parse, owner.unit, "strconv", "ParseUint") {
		return nil, "", 0, false
	}
	input, ok := delegationOrigin(parse.Args[0], map[*ast.Object]delegationValue{args.Obj: {kind: "args"}})
	base, baseOK := numericLiteral(parse.Args[1])
	width, widthOK := numericLiteral(parse.Args[2])
	return value, input.key, width, ok && input.kind == "string" && baseOK && base == 10 && widthOK && (width == 8 || width == 16 || width == 32)
}

func sumUsesConversion(expr ast.Expr, typeName string, id *ast.Ident) bool {
	c, ok := replayCallR04(unparen217(expr), 1)
	return ok && namedBuiltinR03(c.Fun, typeName) && sameID211(unparen217(c.Args[0]), id)
}

func sumUpperBound(owner factFunction, stmt ast.Stmt, total *ast.Ident, maximum uint64) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return false
	}
	condition, ok := unparen217(g.Cond).(*ast.BinaryExpr)
	if !ok || condition.Op != token.GTR || !sumUsesConversion(condition.X, "uint64", total) {
		return false
	}
	bound, ok := numericLiteral(condition.Y)
	if !ok || bound < 0 || uint64(bound) != maximum {
		return false
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return false
	}
	call, ok := replayCallR04(r.Results[0], 1)
	return ok && packageCall211(call, owner.unit, "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk", "Error")
}

func bindUnsignedSumResponse(s Snapshot, f Finding) *unsignedSumResponseProof {
	if f.Category != "CM-G05" || ValidateEvidence(s, f.Evidence) != nil || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	owner, ok := sourceOwner242(s, f)
	if !ok || !responseType222(owner) || owner.decl.Body == nil || !closedCallShape212(owner.decl) || len(owner.decl.Body.List) != 10 {
		return nil
	}
	stmts := owner.decl.Body.List
	args, expr, ok := sumSourceDecl(stmts[0])
	if !ok {
		return nil
	}
	get, ok := replayCallR04(expr, 0)
	if !ok || sdkCallName(get, owner.unit.imports) != "GetArgs" {
		return nil
	}
	left, leftKey, width, leftOK := sumParsedInput(owner, stmts[1], stmts[2], args)
	right, rightKey, rightWidth, rightOK := sumParsedInput(owner, stmts[3], stmts[4], args)
	if !leftOK || !rightOK || rightWidth != width || left.Obj == right.Obj || leftKey == rightKey {
		return nil
	}
	typeName := fmt.Sprintf("uint%d", width)
	for _, name := range []string{typeName, "uint64", "byte", "string", "nil"} {
		if s.sdkPathIndex222.names[name] != 0 {
			return nil
		}
	}
	total, expr, ok := sumSourceDecl(stmts[5])
	if !ok || !factOverlaps(owner.unit.evidence(stmts[5]), f.Evidence) {
		return nil
	}
	add, ok := unparen217(expr).(*ast.BinaryExpr)
	if !ok || add.Op != token.ADD || !sumUsesConversion(add.X, typeName, left) || !sumUsesConversion(add.Y, typeName, right) {
		return nil
	}
	maximum := (uint64(1) << uint(width)) - 1
	if !sumUpperBound(owner, stmts[6], total, maximum) {
		return nil
	}
	value, expr, ok := sumSourceDecl(stmts[7])
	if !ok {
		return nil
	}
	format, ok := replayCallR04(expr, 2)
	if !ok || !packageCall211(format, owner.unit, "strconv", "FormatUint") || !sumUsesConversion(format.Args[0], "uint64", total) {
		return nil
	}
	base, ok := numericLiteral(format.Args[1])
	if !ok || base != 10 {
		return nil
	}
	write, reject, ok := payloadWriteGuard(stmts[8], owner.unit)
	if !ok || sdkCallName(write, owner.unit.imports) != "PutState" || len(write.Args) != 3 || !sameID211(write.Args[2], value) {
		return nil
	}
	success, ok := successCall218(stmts[9], owner.unit)
	if !ok {
		return nil
	}
	payload, ok := byteConversion218(success.Args[0])
	if !ok || !sameID211(payload, value) {
		return nil
	}
	e := owner.unit.evidence
	return &unsignedSumResponseProof{width, maximum, leftKey, rightKey, e(stmts[1]), e(stmts[3]), e(add), e(stmts[6]), e(format), e(write), *reject, e(success)}
}

var weakSumSDKSuccess = regexp.MustCompile("PutState[ `\\t]*(?:调用[ `\\t]*)?成功")
var explicitSumSDKReturn = regexp.MustCompile(`PutState[^。；;\n，,]{0,28}(?:返回[ \t]*(?:err(?:or)?[ \t]*==[ \t]*)?nil|err(?:or)?[ \t]*==[ \t]*nil)`)
var unsupportedSumWriteEffect = regexp.MustCompile(`(?:最终|随后)[^。；;\n]{0,20}(?:写入|保存)[^。；;\n]{0,38}(?:并(?:作为)?|后)[^。；;\n]{0,18}(?:返回|成功响应)|(?:超出声明上限的总和|越界总和|原始(?:算术)?和)被写入`)

func unsignedSumResponseFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}}
	var result []RepairFieldFailure
	bound := false
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		for _, v := range []struct {
			pattern *regexp.Regexp
			code    string
		}{{weakSumSDKSuccess, sumSDKConditionMissing}, {unsupportedSumWriteEffect, sumWriteValueUnproved}} {
			if v.code == sumSDKConditionMissing && (field.name != "preconditions" || explicitSumSDKReturn.MatchString(field.text)) {
				continue
			}
			for _, span := range v.pattern.FindAllStringIndex(field.text, 12) {
				text := field.text[span[0]:span[1]]
				if strings.Contains(text, "候选") || strings.Contains(text, "尝试") || strings.Contains(text, "请求") || strings.Contains(text, "入参") ||
					!sourceConditionOccurrence218(field.text, span[0], span[1]) || immediateNegation207(field.text[:span[0]]) {
					continue
				}
				if !bound {
					if bindUnsignedSumResponse(s, f) == nil {
						return nil
					}
					bound = true
				}
				result = append(result, RepairFieldFailure{Field: field.name, Check: v.code, Text: field.text})
				break
			}
		}
	}
	return result
}

func sourceUnsignedSumFields(s Snapshot, f Finding, add sourceFieldAdder242) {
	p := bindUnsignedSumResponse(s, f)
	if p == nil {
		return
	}
	reason := fmt.Sprintf("源码先把两个已解析的输入转成 uint%d 再相加。数学和超过 %d 时按该位宽回绕。后续条件比较的是回绕结果，该值总在 0 到 %d 之间，故该上界检查无法拒绝数学和超出上界的输入。源码随后将回绕结果格式化成十进制文本并作为 PutState 参数，成功响应使用同一文本。这里核对的是算术、调用参数和返回路径。实际状态应用与链上提交结果待核验。", p.Width, p.Max, p.Max)
	add("reason", "unsigned_sum_source_response", reason, "Finite-width arithmetic and the bound request payload.", p)
	add("basis", "unsigned_sum_source_response", reason, "The checked value and the SDK argument are the same formatted residue.", p)
	preconditions := fmt.Sprintf("进入所示函数，两项输入 %s 和 %s 均按源码的十进制无符号 %d 位解析成功，且其数学和超过 %d。在相关调用正常完成且 PutState 返回 error == nil 时，才会通过源码的写入错误检查并到达所示 Success 响应。写请求携带的是回绕值的十进制文本，链上状态需独立核验。", p.LeftKey, p.RightKey, p.Width, p.Max)
	add("preconditions", "unsigned_sum_source_response", preconditions, "Parse bounds, mathematical overflow and the actual checked SDK response condition.", p)
}
