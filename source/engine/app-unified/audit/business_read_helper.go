package audit

import "go/ast"

type ReplayReadWitness struct {
	Receiver235 *ReplayReceiverWitness235 `json:"receiver_binding235,omitempty"`
	Function    string                    `json:"helper_function"`
	Namespace   string                    `json:"namespace"`
	Call        Evidence                  `json:"call"`
	Helper      Evidence                  `json:"helper"`
	SDKRead     Evidence                  `json:"sdk_read"`
}

type boundReplayRead struct {
	receiverInit235 *ast.AssignStmt
	namespace       string
	key             ast.Expr
	witness         ReplayReadWitness
}

// Resolve one transparent free-function wrapper. No inlining/evaluation of
// arbitrary callees: exactly return SDK.GetState(constant, same string param).
func transparentReplayRead(owner *factUnit, c *ast.CallExpr, parameter *ast.Ident, functions map[string][]factFunction) (boundReplayRead, bool) {
	var empty boundReplayRead
	name, ok := c.Fun.(*ast.Ident)
	if !ok || (name.Obj != nil && name.Obj.Kind != ast.Fun) || len(c.Args) != 1 || !boundID(c.Args[0], parameter) {
		return empty, false
	}
	list := functions[name.Name]
	if len(list) != 1 {
		return empty, false
	}
	f, u := list[0].decl, list[0].unit
	if f.Recv != nil || f.Body == nil || len(f.Body.List) != 1 || f.Type.TypeParams != nil || u.tree.Name.Name != owner.tree.Name.Name || len(f.Type.Params.List) != 1 || len(f.Type.Params.List[0].Names) != 1 || f.Type.Results == nil || len(f.Type.Results.List) != 2 {
		return empty, false
	}
	param := f.Type.Params.List[0]
	typ, ok := param.Type.(*ast.Ident)
	if !ok || typ.Name != "string" || typ.Obj != nil {
		return empty, false
	}
	for i, want := range []string{"string", "error"} {
		result := f.Type.Results.List[i]
		id, ok := result.Type.(*ast.Ident)
		if !ok || id.Name != want || id.Obj != nil || len(result.Names) > 1 {
			return empty, false
		}
	}
	ret, ok := f.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return empty, false
	}
	read, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || sdkCallName(read, u.imports) != "GetState" || len(read.Args) != 2 || !boundID(read.Args[1], param.Names[0]) {
		return empty, false
	}
	ns, ok := literalString(read.Args[0])
	if !ok {
		return empty, false
	}
	return boundReplayRead{namespace: ns, key: c.Args[0], witness: ReplayReadWitness{Function: name.Name, Namespace: ns, Call: owner.evidence(c), Helper: u.evidence(f), SDKRead: u.evidence(read)}}, true
}
