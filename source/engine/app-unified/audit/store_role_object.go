package audit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

type objectRoleTrace struct {
	parents   []*ast.FuncDecl
	remaining *int
}

func objectRoleWording(policy StoreMapRolePolicy) (string, string) {
	who := "直接调用者"
	if policy.Identity == "Origin" {
		who = "交易原始发起者"
	}
	reason := fmt.Sprintf("入口参数 %q 沿本地调用传至 %s 的写入键。到达该写调用前，已核对的源码路径缺少策略要求的 %s() 与 %s/%s 账本角色比较。", strings.TrimPrefix(policy.ProtectedKey, "$"), policy.ProtectedMap, policy.Identity, policy.RoleMap, policy.RoleKey)
	advice := fmt.Sprintf("在受保护操作之前，通过 SDK %s() 读取%s，并读取 %s/%s。身份读取或角色读取失败、身份不匹配时返回错误；沿用入口传入的业务对象及原有参数验证和写入错误处理。", policy.Identity, who, policy.RoleMap, policy.RoleKey)
	return reason, advice
}

func objectAssignedCall(stmt ast.Stmt) *ast.CallExpr {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || (a.Tok != token.DEFINE && a.Tok != token.ASSIGN) || len(a.Rhs) != 1 || len(a.Lhs) != 1 {
		return nil
	}
	if _, ok := a.Lhs[0].(*ast.Ident); !ok {
		return nil
	}
	call, _ := a.Rhs[0].(*ast.CallExpr)
	return call
}

func (f *storeRoleFlow) objectChild(call *ast.CallExpr) (storeRoleFlow, bool) {
	if call.Ellipsis.IsValid() || len(f.object.parents) >= 6 || *f.object.remaining <= 0 {
		return storeRoleFlow{}, false
	}
	fn, ok := f.owner.p.guardDefinition(f.owner.fn, call.Fun)
	if !ok || fn.fn.Body == nil || fn.fn.Type.TypeParams != nil || len(fn.fn.Body.List) == 0 || len(fn.fn.Body.List) > 80 ||
		fn.fn == f.owner.fn || fn.fn.Type.Params.NumFields() != len(call.Args) {
		return storeRoleFlow{}, false
	}
	for _, parent := range f.object.parents {
		if parent == fn.fn {
			return storeRoleFlow{}, false
		}
	}
	*f.object.remaining--
	parents := append(append([]*ast.FuncDecl(nil), f.object.parents...), f.owner.fn)
	child := storeRoleFlow{owner: fn, policy: f.policy, utilities: f.utilities, describe: f.describe,
		object: &objectRoleTrace{parents: parents, remaining: f.object.remaining}, values: map[*ast.Object]storeRoleValue{},
		checked: append([]Evidence(nil), f.checked...), conditions: append([]string(nil), f.conditions...),
		authority: f.authority, authorityCtor: f.authorityCtor}
	i := 0
	for _, field := range fn.fn.Type.Params.List {
		kind := storeRoleTypedName(fn.p, field.Type)
		if ptr, ok := field.Type.(*ast.StarExpr); ok && fn.p.symbol(ptr.X) == storeRoleSDKPackage+".StoreMap" {
			kind = roleMap
		}
		if len(field.Names) == 0 || kind == roleUnknown || (kind == roleAmount && !f.utilities) {
			return storeRoleFlow{}, false
		}
		for _, name := range field.Names {
			v := f.value(call.Args[i])
			if name.Obj == nil || v.kind != kind {
				return storeRoleFlow{}, false
			}
			child.values[name.Obj] = v
			i++
		}
	}
	return child, true
}

func (f *storeRoleFlow) objectResponseFunction() bool {
	p := f.owner.p
	return responseType222(factFunction{&factUnit{p.f, p.tree, p.set, p.imports}, f.owner.fn})
}

func (f *storeRoleFlow) objectErrorFunction() bool {
	r := f.owner.fn.Type.Results
	return r != nil && r.NumFields() == 1 && storeRoleBuiltin(r.List[0].Type, "error")
}

func (f *storeRoleFlow) objectAmountErrorFunction() bool {
	r := f.owner.fn.Type.Results
	return f.utilities && r != nil && len(r.List) == 2 && r.NumFields() == 2 &&
		storeRoleTypedName(f.owner.p, r.List[0].Type) == roleAmount && storeRoleBuiltin(r.List[1].Type, "error")
}

func (f *storeRoleFlow) objectMapKey(expr ast.Expr) storeRoleValue {
	lit, ok := expr.(*ast.CompositeLit)
	if !ok || len(lit.Elts) != 1 {
		return storeRoleValue{}
	}
	typ, ok := lit.Type.(*ast.ArrayType)
	if !ok || typ.Len != nil || !storeRoleBuiltin(typ.Elt, "string") {
		return storeRoleValue{}
	}
	return f.value(lit.Elts[0])
}

func (f *storeRoleFlow) objectValue(expr ast.Expr) storeRoleValue {
	p := f.owner.p
	switch x := expr.(type) {
	case *ast.IndexExpr:
		if f.value(x.X).kind == roleArgs {
			key := f.value(x.Index)
			if key.kind == roleString && key.constant {
				return storeRoleValue{kind: roleBytes, argument: key.text, input: detectionEvidence(p, x)}
			}
		}
	case *ast.SelectorExpr:
		switch p.symbol(x) {
		case storeRoleSDKPackage + ".OK":
			return storeRoleValue{kind: roleInt}
		case storeRoleUtilities + "/safemath.SafeUintOne":
			if f.utilities {
				return storeRoleValue{kind: roleAmount}
			}
		}
		if f.value(x.X).kind == roleResponse {
			switch x.Sel.Name {
			case "Status":
				return storeRoleValue{kind: roleInt}
			case "Payload":
				return storeRoleValue{kind: roleBytes}
			case "Message":
				return storeRoleValue{kind: roleString}
			}
		}
	case *ast.BinaryExpr:
		if (x.Op == token.GTR || x.Op == token.LSS || x.Op == token.GEQ || x.Op == token.LEQ) &&
			f.value(x.X).kind == roleInt && f.value(x.Y).kind == roleInt {
			return storeRoleValue{kind: roleBool}
		}
	case *ast.CallExpr:
		if !x.Ellipsis.IsValid() && len(x.Args) == 1 && storeRoleBuiltin(x.Fun, "string") {
			arg := f.value(x.Args[0])
			if arg.kind == roleBytes || arg.kind == roleString {
				arg.kind = roleString
				return arg
			}
		}
		if p.symbol(x.Fun) == "fmt.Sprintf" && f.objectFormatArgs(x) {
			return storeRoleValue{kind: roleString}
		}
	}
	return storeRoleValue{}
}

func (f *storeRoleFlow) objectFormatArgs(call *ast.CallExpr) bool {
	if call.Ellipsis.IsValid() || len(call.Args) == 0 || !f.value(call.Args[0]).constant {
		return false
	}
	for _, arg := range call.Args[1:] {
		switch f.value(arg).kind {
		case roleInt, roleString, roleBytes, roleError, roleCaller:
		default:
			return false
		}
	}
	return true
}

func (f *storeRoleFlow) objectErrorReturn(ret *ast.ReturnStmt) bool {
	if f.objectAmountErrorFunction() {
		if len(ret.Results) != 2 || !nilLiteral(ret.Results[0]) {
			return false
		}
	} else if !f.objectErrorFunction() || len(ret.Results) != 1 {
		return false
	}
	call, ok := ret.Results[len(ret.Results)-1].(*ast.CallExpr)
	return ok && f.owner.p.symbol(call.Fun) == "fmt.Errorf" && f.objectFormatArgs(call)
}

// Summarize a read helper only after its entire continuation is accounted for.
// Unknown calls, writes, cycles, opaque returns or non-returning error branches stop the proof.
func (f *storeRoleFlow) objectReadResults(call *ast.CallExpr) []storeRoleValue {
	child, ok := f.objectChild(call)
	if !ok || (!child.objectResponseFunction() && !child.objectAmountErrorFunction()) {
		return nil
	}
	body := child.owner.fn.Body.List
	end, ok := body[len(body)-1].(*ast.ReturnStmt)
	if !ok || !child.prefix(body[:len(body)-1]) {
		return nil
	}
	if child.objectResponseFunction() && len(end.Results) == 1 {
		success, ok := end.Results[0].(*ast.CallExpr)
		if ok && !success.Ellipsis.IsValid() && child.owner.p.symbol(success.Fun) == storeRoleSDKPackage+".Success" &&
			len(success.Args) == 1 && (nilLiteral(success.Args[0]) || child.value(success.Args[0]).kind == roleBytes) {
			return []storeRoleValue{{kind: roleResponse}}
		}
	}
	if child.objectAmountErrorFunction() && len(end.Results) == 2 && nilLiteral(end.Results[1]) && child.value(end.Results[0]).kind == roleAmount {
		return []storeRoleValue{{kind: roleAmount}, {kind: roleError, success: "本地辅助函数 " + child.owner.fn.Name.Name + " 成功返回"}}
	}
	return nil
}
