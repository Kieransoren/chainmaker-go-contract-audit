package audit

import (
	"fmt"
	"go/ast"
	"go/token"
)

const storeRoleSDKPackage = storeRoleSDK + "/sdk"
const storeRoleCrypto = "chainmaker.org/chainmaker/common/v2/crypto"

type storeRoleKind uint8

const (
	roleUnknown storeRoleKind = iota
	roleString
	roleBytes
	roleInt
	roleBool
	roleArgs
	roleAmount
	roleError
	roleMap
	roleCaller
	roleAdministrator
	roleResponse
)

type storeRoleValue struct {
	argument    string
	input       Evidence
	kind        storeRoleKind
	text        string
	constant    bool
	evidence    Evidence
	constructor Evidence
	success     string
}

type storeRoleFlow struct {
	object        *objectRoleTrace
	owner         ruleFunction
	policy        StoreMapRolePolicy
	utilities     bool
	values        map[*ast.Object]storeRoleValue
	checked       []Evidence
	conditions    []string
	describe      bool
	authority     *AuthorityBinding
	authorityCtor Evidence
}

func storeRoleTypedName(p parsed, expr ast.Expr) storeRoleKind {
	if builtin, ok := expr.(*ast.Ident); ok && builtin.Name == "string" && builtin.Obj == nil {
		return roleString
	}
	if ptr, ok := expr.(*ast.StarExpr); ok && p.symbol(ptr.X) == storeRoleUtilities+"/safemath.SafeUint256" {
		return roleAmount
	}
	return roleUnknown
}

func (f *storeRoleFlow) setupParameters() bool {
	for _, field := range f.owner.fn.Type.Params.List {
		kind := storeRoleTypedName(f.owner.p, field.Type)
		if kind == roleUnknown || kind == roleAmount && !f.utilities || len(field.Names) == 0 {
			return false
		}
		for _, id := range field.Names {
			if id.Obj == nil {
				return false
			}
			f.values[id.Obj] = storeRoleValue{kind: kind}
		}
	}
	return true
}

func (f *storeRoleFlow) value(expr ast.Expr) storeRoleValue {
	p := f.owner.p
	if f.object != nil {
		if v := f.objectValue(expr); v.kind != roleUnknown {
			return v
		}
	}
	switch x := expr.(type) {
	case *ast.ParenExpr:
		return f.value(x.X)
	case *ast.BasicLit:
		if text, ok := literalString(x); ok {
			return storeRoleValue{kind: roleString, text: text, constant: true}
		}
		if x.Kind == token.INT {
			return storeRoleValue{kind: roleInt}
		}
	case *ast.Ident:
		if val := f.values[x.Obj]; val.kind != roleUnknown {
			return val
		}
		if text, ok := storeRoleConstant(x); ok {
			return storeRoleValue{kind: roleString, text: text, constant: true}
		}
	case *ast.IndexExpr:
		if f.value(x.X).kind == roleArgs && f.value(x.Index).kind == roleString {
			return storeRoleValue{kind: roleBytes}
		}
	case *ast.UnaryExpr:
		if x.Op == token.NOT && f.value(x.X).kind == roleBool {
			return storeRoleValue{kind: roleBool}
		}
	case *ast.BinaryExpr:
		a, b := f.value(x.X).kind, f.value(x.Y).kind
		if (x.Op == token.NEQ || x.Op == token.EQL) && a != roleUnknown && a == b && a != roleMap && a != roleArgs && a != roleBytes {
			return storeRoleValue{kind: roleBool}
		}
	case *ast.CallExpr:
		if x.Ellipsis.IsValid() {
			break
		}
		if id, ok := x.Fun.(*ast.Ident); ok && id.Obj == nil && len(x.Args) == 1 {
			arg := f.value(x.Args[0]).kind
			if id.Name == "string" && (arg == roleAdministrator || arg == roleBytes || arg == roleString) {
				return storeRoleValue{kind: roleString}
			}
			if id.Name == "len" && (arg == roleString || arg == roleBytes) {
				return storeRoleValue{kind: roleInt}
			}
		}
		if array, ok := x.Fun.(*ast.ArrayType); ok && array.Len == nil && len(x.Args) == 1 &&
			storeRoleBuiltin(array.Elt, "byte") && f.value(x.Args[0]).kind == roleString {
			return storeRoleValue{kind: roleBytes}
		}
		if f.utilities && len(x.Args) == 1 && f.value(x.Args[0]).kind == roleString {
			switch p.symbol(x.Fun) {
			case storeRoleUtilities + "/address.IsValidAddress", storeRoleUtilities + "/address.IsZeroAddress":
				return storeRoleValue{kind: roleBool}
			}
		}
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && len(x.Args) == 0 {
			switch f.value(sel.X).kind {
			case roleAmount:
				if f.utilities && sel.Sel.Name == "ToString" {
					return storeRoleValue{kind: roleString}
				}
			case roleError:
				if sel.Sel.Name == "Error" {
					return storeRoleValue{kind: roleString}
				}
			}
		}
		if p.symbol(x.Fun) == "fmt.Sprintf" && len(x.Args) > 0 && f.value(x.Args[0]).constant {
			for _, arg := range x.Args[1:] {
				kind := f.value(arg).kind
				if kind != roleError && kind != roleString && kind != roleInt && kind != roleBytes {
					return storeRoleValue{}
				}
			}
			return storeRoleValue{kind: roleString}
		}
	}
	return storeRoleValue{}
}

func storeRoleBuiltin(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name && id.Obj == nil
}

func storeRoleConstant(id *ast.Ident) (string, bool) {
	if id.Obj == nil || id.Obj.Kind != ast.Con {
		return "", false
	}
	spec, ok := id.Obj.Decl.(*ast.ValueSpec)
	if !ok || spec.Type != nil || len(spec.Names) != len(spec.Values) {
		return "", false
	}
	for i, name := range spec.Names {
		if name.Obj == id.Obj {
			return literalString(spec.Values[i])
		}
	}
	return "", false
}

func (f *storeRoleFlow) mapKey(expr ast.Expr) (string, bool) {
	literal, ok := expr.(*ast.CompositeLit)
	if !ok || len(literal.Elts) != 1 {
		return "", false
	}
	array, ok := literal.Type.(*ast.ArrayType)
	if !ok || array.Len != nil || !storeRoleBuiltin(array.Elt, "string") {
		return "", false
	}
	key := f.value(literal.Elts[0])
	return key.text, key.kind == roleString && key.constant
}

func (f *storeRoleFlow) results(expr ast.Expr) []storeRoleValue {
	p := f.owner.p
	result := f.value(expr)
	if result.kind != roleUnknown && result.kind != roleMap {
		return []storeRoleValue{result}
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return nil
	}
	where := detectionEvidence(p, call)
	errValue := storeRoleValue{kind: roleError}
	switch sdkCallName(call, p.imports) {
	case "GetArgs":
		if len(call.Args) == 0 {
			return []storeRoleValue{{kind: roleArgs}}
		}
	case "Sender", "Origin":
		if len(call.Args) == 0 && sdkCallName(call, p.imports) == f.policy.Identity {
			errValue.success = "SDK " + f.policy.Identity + " 读取成功"
			return []storeRoleValue{{kind: roleCaller, evidence: where}, errValue}
		}
	}
	switch p.symbol(call.Fun) {
	case storeRoleSDKPackage + ".NewStoreMap":
		if len(call.Args) == 3 {
			name := f.value(call.Args[0])
			depth, known := numericLiteral(call.Args[1])
			if name.kind == roleString && name.constant && known && depth == 1 && p.symbol(call.Args[2]) == storeRoleCrypto+".HASH_TYPE_SHA256" {
				errValue.success = "NewStoreMap 调用成功"
				return []storeRoleValue{{kind: roleMap, text: name.text, constructor: where}, errValue}
			}
		}
	case storeRoleUtilities + "/safemath.ParseSafeUint256":
		if f.utilities && len(call.Args) == 1 && f.value(call.Args[0]).kind == roleString {
			return []storeRoleValue{{kind: roleAmount}, {kind: roleBool, success: "ParseSafeUint256 解析成功"}}
		}
	case storeRoleUtilities + "/safemath.SafeAdd":
		if f.utilities && len(call.Args) == 2 && f.value(call.Args[0]).kind == roleAmount && f.value(call.Args[1]).kind == roleAmount {
			return []storeRoleValue{{kind: roleAmount}, {kind: roleBool, success: "SafeAdd 受检加法成功"}}
		}
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" && len(call.Args) == 1 {
		m := f.value(sel.X)
		key, known := f.mapKey(call.Args[0])
		if m.kind == roleMap && (known || (f.object != nil && f.objectMapKey(call.Args[0]).kind == roleString)) {
			v := storeRoleValue{kind: roleBytes}
			if known && m.text == f.policy.RoleMap && key == f.policy.RoleKey {
				v = storeRoleValue{kind: roleAdministrator, evidence: where, constructor: m.constructor}
			}
			errValue.success = "StoreMap.Get 读取成功"
			return []storeRoleValue{v, errValue}
		}
	}
	if f.object != nil {
		return f.objectReadResults(call)
	}
	return nil
}

func (f *storeRoleFlow) returnsError(branch *ast.IfStmt) bool {
	if branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	if f.object != nil && f.objectErrorReturn(ret) {
		return true
	}
	if len(ret.Results) != 1 || (f.object != nil && !f.objectResponseFunction()) {
		return false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	return ok && !call.Ellipsis.IsValid() && len(call.Args) == 1 &&
		f.owner.p.symbol(call.Fun) == storeRoleSDKPackage+".Error" && f.value(call.Args[0]).kind == roleString
}

func (f *storeRoleFlow) reject(branch *ast.IfStmt) bool {
	if !f.returnsError(branch) {
		return false
	}
	var success string
	if unary, ok := unparen217(branch.Cond).(*ast.UnaryExpr); ok && unary.Op == token.NOT {
		success = f.value(unary.X).success
	}
	f.noteGuard(branch, success)
	cond, ok := branch.Cond.(*ast.BinaryExpr)
	if ok && cond.Op == token.NEQ {
		caller, admin := f.value(cond.X), f.roleConversion(cond.Y)
		if caller.kind != roleCaller {
			caller, admin = f.value(cond.Y), f.roleConversion(cond.X)
		}
		if caller.kind == roleCaller && admin.kind == roleAdministrator {
			f.authority = &AuthorityBinding{Kind: "SDK_CALLER_EQUALS_STOREMAP_ROLE",
				IdentityMethod: f.policy.Identity, IdentityScope: detectionIdentityScope(f.policy.Identity),
				Identity: caller.evidence, Authority: admin.evidence, Decision: detectionEvidence(f.owner.p, branch)}
			f.authorityCtor = admin.constructor
			return true
		}
	}
	return f.value(branch.Cond).kind == roleBool
}

func (f *storeRoleFlow) noteGuard(branch *ast.IfStmt, success string) {
	at := detectionEvidence(f.owner.p, branch)
	f.checked = append(f.checked, at)
	if !f.describe {
		return
	}
	if success == "" {
		when := detectionEvidence(f.owner.p, branch.Cond)
		success = "提前返回条件「" + when.Quote + "」为假"
	}
	f.conditions = append(f.conditions, fmt.Sprintf("%s（%s 第 %d 行）", success, at.File, at.StartLine))
}

func (f *storeRoleFlow) roleConversion(expr ast.Expr) storeRoleValue {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 && !call.Ellipsis.IsValid() && storeRoleBuiltin(call.Fun, "string") {
		return f.value(call.Args[0])
	}
	return storeRoleValue{}
}

func (f *storeRoleFlow) assign(n *ast.AssignStmt) (*ast.Ident, bool) {
	if len(n.Rhs) != 1 || n.Tok != token.DEFINE && n.Tok != token.ASSIGN {
		return nil, false
	}
	values := f.results(n.Rhs[0])
	if len(values) == 0 || len(n.Lhs) != len(values) {
		return nil, false
	}
	var errID *ast.Ident
	for i, lhs := range n.Lhs {
		id, ok := lhs.(*ast.Ident)
		if !ok || id.Obj == nil || globalWrite(lhs, f.owner.p) {
			return nil, false
		}
		if values[i].kind == roleError {
			errID = id
		}
		f.values[id.Obj] = values[i]
	}
	return errID, true
}

func (f *storeRoleFlow) step(statements []ast.Stmt, i int) (int, bool) {
	switch stmt := statements[i].(type) {
	case *ast.AssignStmt:
		errID, ok := f.assign(stmt)
		if !ok || errID == nil {
			return i + 1, ok
		}
		if i+1 >= len(statements) {
			return i, false
		}
		next, ok := statements[i+1].(*ast.IfStmt)
		if !ok || !guardComparison(next.Cond, errID, nilLiteral) || !f.returnsError(next) {
			return i, false
		}
		f.noteGuard(next, f.values[errID.Obj].success)
		return i + 2, true
	case *ast.IfStmt:
		return i + 1, f.reject(stmt)
	}
	return i, false
}

func (f *storeRoleFlow) prefix(statements []ast.Stmt) bool {
	for i := 0; i < len(statements); {
		next, ok := f.step(statements, i)
		if !ok {
			return false
		}
		i = next
	}
	return true
}

func (f *storeRoleFlow) protectedWrite(stmt ast.Stmt) (*ast.CallExpr, Evidence) {
	var expression ast.Expr
	switch node := stmt.(type) {
	case *ast.AssignStmt:
		if len(node.Rhs) == 1 {
			expression = node.Rhs[0]
		}
	case *ast.ExprStmt:
		expression = node.X
	case *ast.IfStmt:
		if node.Init != nil {
			return f.protectedWrite(node.Init)
		}
	}
	call, ok := expression.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 || call.Ellipsis.IsValid() {
		return nil, Evidence{}
	}
	selectors, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selectors.Sel.Name != "Set" {
		return nil, Evidence{}
	}
	m := f.value(selectors.X)
	key, known := f.mapKey(call.Args[0])
	if f.object != nil {
		v := f.objectMapKey(call.Args[0])
		known = v.kind == roleString && v.argument != ""
		key = "$" + v.argument
	}
	if m.kind != roleMap || m.text != f.policy.ProtectedMap || !known || key != f.policy.ProtectedKey ||
		f.value(call.Args[1]).kind != roleBytes {
		return nil, Evidence{}
	}
	return call, m.constructor
}
