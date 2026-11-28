package audit

import (
	"go/ast"
	"go/token"
	"sort"
	"strings"
)

const receiverReplayVersionR01 = "source-replay-receiver/1.1"
const receiverReplayScopeR01 = "Closed supplied-source proof: canonical single-case receiver dispatch; unused empty-struct receiver; immutable GetArgs strings and aliases; at most four pure helper declarations per expression; string/TrimSpace or literal values; explicit nonempty-input guards; checked marker read, duplicate rejection, business write and marker write, then payload Success. A normalization rule must be explicitly bound in audit-policy.json,not inferred from helper names or comments. Normal calls/evaluation and nil SDK errors are assumptions. A counterexample uses a consistent chosen abstract applied state;it is not target execution,observed persistence/commit,rollback,concurrency safety or tested-advice approval. Unsupported shapes remain unresolved."

// A value is a literal or one immutable string argument,optionally TrimSpace'd.
// No model-authored expression or executable uploaded code enters this domain.
type receiverValueR01 struct {
	Kind    string `json:"kind"`
	Key     string `json:"argument_key,omitempty"`
	Trim    bool   `json:"trim_space,omitempty"`
	Literal string `json:"literal,omitempty"`
}

func (v receiverValueR01) eval(args map[string]string) string {
	if v.Kind == "literal" {
		return v.Literal
	}
	s := args[v.Key]
	if v.Trim {
		s = strings.TrimSpace(s)
	}
	return s
}

type ReceiverReplayCounterexampleR01 struct {
	First             map[string]string `json:"first_arguments"`
	Second            map[string]string `json:"second_arguments"`
	LogicalIdentifier string            `json:"same_logical_identifier"`
	FirstReadKey      string            `json:"first_marker_read_key"`
	FirstWriteKey     string            `json:"first_marker_write_key"`
	FirstMarker       string            `json:"first_marker_value"`
	SecondReadKey     string            `json:"second_marker_read_key"`
	SecondReadValue   string            `json:"second_marker_read_value"`
	BothSourceSuccess bool              `json:"both_conditional_source_success"`
}
type ReceiverReplayProofR01 struct {
	Locals             map[string]receiverValueR01      `json:"verified_local_values"`
	IdentifierLocal    string                           `json:"identifier_local"`
	IdentifierGuard    *Evidence                        `json:"identifier_nonempty_guard,omitempty"`
	MarkerWrite        Evidence                         `json:"marker_write"`
	ID                 string                           `json:"proof_id"`
	Policy             string                           `json:"proof_policy"`
	SourceDigest       string                           `json:"source_digest"`
	ReplayPolicyDigest string                           `json:"replay_policy_digest"`
	SDKSHA             string                           `json:"sdk_interface_sha256"`
	Function           string                           `json:"function"`
	Method             string                           `json:"dispatch_method"`
	Requirement        ReplayRequirement                `json:"requirement"`
	SourceStatus       string                           `json:"source_status"`
	Identifier         receiverValueR01                 `json:"logical_identifier"`
	ReadKey            receiverValueR01                 `json:"marker_read_key"`
	WriteKey           receiverValueR01                 `json:"marker_write_key"`
	Marker             receiverValueR01                 `json:"marker_value"`
	Payload            receiverValueR01                 `json:"business_and_return_value"`
	Nonempty           []receiverValueR01               `json:"nonempty_input_guards"`
	Counterexample     *ReceiverReplayCounterexampleR01 `json:"conditional_counterexample,omitempty"`
	Evidence           []Evidence                       `json:"source_evidence"`
	Assumptions        []string                         `json:"assumptions"`
	Scope              string                           `json:"scope"`
}
type receiverAnalyzerR01 struct {
	x        *flowIndex211
	dir      string
	evidence []Evidence
	budget   int
}

func (a *receiverAnalyzerR01) add(f factFunction, n ast.Node) {
	a.evidence = append(a.evidence, f.unit.evidence(n))
}
func (a *receiverAnalyzerR01) helper(c *ast.CallExpr, caller factFunction, env map[*ast.Object]receiverValueR01, stack map[string]bool) (factFunction, map[*ast.Object]receiverValueR01, bool) {
	id, ok := c.Fun.(*ast.Ident)
	if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || len(stack) >= 4 || stack[id.Name] || len(a.x.functions[id.Name]) != 1 {
		return factFunction{}, nil, false
	}
	f := a.x.functions[id.Name][0]
	if f.decl.Recv != nil || f.decl.Type.TypeParams != nil || f.decl.Body == nil || len(f.decl.Body.List) != 1 || sourceDirectoryR04(f.unit.file.Path) != a.dir {
		return factFunction{}, nil, false
	}
	if id.Obj != nil && id.Obj != f.decl.Name.Obj {
		return factFunction{}, nil, false
	}
	ps, ks, ok := delegationParameters(f)
	if !ok || len(ps) != len(c.Args) {
		return factFunction{}, nil, false
	}
	out := map[*ast.Object]receiverValueR01{}
	for i, p := range ps {
		v, yes := a.expr(c.Args[i], caller, env, stack)
		if !yes || ks[i] != "string" || v.Kind == "args" {
			return factFunction{}, nil, false
		}
		out[p.Obj] = v
	}
	a.add(f, f.decl)
	return f, out, true
}
func (a *receiverAnalyzerR01) expr(e ast.Expr, f factFunction, env map[*ast.Object]receiverValueR01, stack map[string]bool) (receiverValueR01, bool) {
	a.budget++
	if a.budget > 512 {
		return receiverValueR01{}, false
	}
	if v, ok := literalString(e); ok {
		return receiverValueR01{Kind: "literal", Literal: v}, true
	}
	if id, ok := e.(*ast.Ident); ok && id.Obj != nil {
		v, yes := env[id.Obj]
		return v, yes
	}
	c, ok := e.(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() {
		return receiverValueR01{}, false
	}
	if namedBuiltinR03(c.Fun, "string") && len(c.Args) == 1 {
		ix, yes := c.Args[0].(*ast.IndexExpr)
		if !yes {
			return receiverValueR01{}, false
		}
		v, yes := a.expr(ix.X, f, env, stack)
		key, kOK := literalString(ix.Index)
		if yes && v.Kind == "args" && kOK && key != "" {
			return receiverValueR01{Kind: "input", Key: key}, true
		}
		return receiverValueR01{}, false
	}
	if packageCall211(c, f.unit, "strings", "TrimSpace") && len(c.Args) == 1 {
		v, yes := a.expr(c.Args[0], f, env, stack)
		if !yes || v.Kind == "args" {
			return receiverValueR01{}, false
		}
		if v.Kind == "literal" {
			v.Literal = strings.TrimSpace(v.Literal)
		} else {
			v.Trim = true
		}
		return v, true
	}
	h, henv, ok := a.helper(c, f, env, stack)
	if !ok || !stringResult211(h.decl) {
		return receiverValueR01{}, false
	}
	r, ok := h.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return receiverValueR01{}, false
	}
	stack[h.decl.Name.Name] = true
	v, ok := a.expr(r.Results[0], h, henv, stack)
	delete(stack, h.decl.Name.Name)
	return v, ok && v.Kind != "args"
}
func (a *receiverAnalyzerR01) read(c *ast.CallExpr, f factFunction, env map[*ast.Object]receiverValueR01, stack map[string]bool) (string, receiverValueR01, bool) {
	a.budget++
	if a.budget > 512 {
		return "", receiverValueR01{}, false
	}
	if c.Ellipsis.IsValid() {
		return "", receiverValueR01{}, false
	}
	if sdkCallName(c, f.unit.imports) == "GetState" && len(c.Args) == 2 {
		ns, ok := literalString(c.Args[0])
		v, yes := a.expr(c.Args[1], f, env, stack)
		return ns, v, ok && ns != "" && yes && v.Kind != "args"
	}
	h, henv, ok := a.helper(c, f, env, stack)
	if !ok {
		return "", receiverValueR01{}, false
	}
	rs := h.decl.Type.Results
	if rs == nil || len(rs.List) != 2 || len(rs.List[0].Names) != 0 || len(rs.List[1].Names) != 0 || !namedBuiltinR03(rs.List[0].Type, "string") || !namedBuiltinR03(rs.List[1].Type, "error") {
		return "", receiverValueR01{}, false
	}
	nested, ok := delegationReturn(h)
	if !ok {
		return "", receiverValueR01{}, false
	}
	stack[h.decl.Name.Name] = true
	ns, v, ok := a.read(nested, h, henv, stack)
	delete(stack, h.decl.Name.Name)
	return ns, v, ok
}
func receiverPointerR01(f factFunction) bool {
	if f.decl.Recv == nil || len(f.decl.Recv.List) != 1 {
		return false
	}
	p, ok := f.decl.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	_, ok = p.X.(*ast.Ident)
	return ok
}
func receiverRouteR01(x *flowIndex211, root factFunction) (string, []Evidence, bool) {
	routers := 0
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == "InvokeContract" {
			routers++
		}
	}
	if routers != 1 {
		return "", nil, false
	}
	receiver := replayReceiverType(root.decl)
	if !receiverPointerR01(root) || receiver == "" || receiver == "?" || root.decl.Type.TypeParams != nil || !delegationResponse(root) {
		return "", nil, false
	}
	ps, _, ok := delegationParameters(root)
	if !ok || len(ps) != 0 || len(root.decl.Body.List) > 32 || len(root.decl.Recv.List[0].Names) != 1 {
		return "", nil, false
	}
	recv := root.decl.Recv.List[0].Names[0]
	used := false
	ast.Inspect(root.decl.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Obj == recv.Obj {
			used = true
		}
		return true
	})
	if used {
		return "", nil, false
	}
	methods := map[string]factFunction{}
	typeCount := 0
	for _, u := range x.units {
		for _, d := range u.tree.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				for _, sp := range g.Specs {
					if t, ok := sp.(*ast.TypeSpec); ok && t.Name.Name == receiver {
						st, yes := t.Type.(*ast.StructType)
						if !yes || t.Assign.IsValid() || t.TypeParams != nil || len(st.Fields.List) != 0 || sourceDirectoryR04(u.file.Path) != sourceDirectoryR04(root.unit.file.Path) {
							return "", nil, false
						}
						typeCount++
					}
				}
			}
		}
	}
	if typeCount != 1 {
		return "", nil, false
	}
	for _, f := range x.allFunctions {
		if f.decl.Recv != nil && replayReceiverType(f.decl) == receiver {
			name := f.decl.Name.Name
			if _, exists := methods[name]; exists || !receiverPointerR01(f) || sourceDirectoryR04(f.unit.file.Path) != sourceDirectoryR04(root.unit.file.Path) {
				return "", nil, false
			}
			methods[name] = f
			if name != root.decl.Name.Name && name != "InvokeContract" && name != "InitContract" && name != "UpgradeContract" {
				return "", nil, false
			}
		}
	}
	if len(methods) != 4 {
		return "", nil, false
	}
	for _, name := range []string{"InitContract", "UpgradeContract"} {
		f, yes := methods[name]
		if !yes {
			return "", nil, false
		}
		ps, _, yes := delegationParameters(f)
		c, cOK := delegationReturn(f)
		if !yes || len(ps) != 0 || !delegationResponse(f) || !cOK || len(c.Args) != 1 || !replaySDKFunctionR04(c, f.unit, "Success") || !namedBuiltinR03(c.Args[0], "nil") {
			return "", nil, false
		}
	}
	router, ok := methods["InvokeContract"]
	if !ok || len(router.decl.Recv.List[0].Names) != 1 || !delegationResponse(router) {
		return "", nil, false
	}
	ps, ks, ok := delegationParameters(router)
	if !ok || len(ps) != 1 || ks[0] != "string" || len(router.decl.Body.List) != 1 {
		return "", nil, false
	}
	sw, ok := router.decl.Body.List[0].(*ast.SwitchStmt)
	if !ok || sw.Init != nil || !sameID211(sw.Tag, ps[0]) || len(sw.Body.List) != 2 {
		return "", nil, false
	}
	method := ""
	defaultFound := false
	for _, stmt := range sw.Body.List {
		cc, yes := stmt.(*ast.CaseClause)
		if !yes || len(cc.Body) != 1 {
			return "", nil, false
		}
		f := router
		f.decl = &ast.FuncDecl{Type: router.decl.Type, Body: &ast.BlockStmt{List: cc.Body}}
		if len(cc.List) == 0 {
			if defaultFound || !delegationErrorLiteral(f) {
				return "", nil, false
			}
			defaultFound = true
			continue
		}
		if len(cc.List) != 1 || method != "" {
			return "", nil, false
		}
		method, yes = literalString(cc.List[0])
		if !yes || method == "" {
			return "", nil, false
		}
		c, yes := delegationReturn(f)
		if !yes || len(c.Args) != 0 {
			return "", nil, false
		}
		sel, yes := c.Fun.(*ast.SelectorExpr)
		if !yes || sel.Sel.Name != root.decl.Name.Name || !sameID211(sel.X, router.decl.Recv.List[0].Names[0]) {
			return "", nil, false
		}
	}
	return method, []Evidence{router.unit.evidence(router.decl), root.unit.evidence(root.decl)}, method != "" && defaultFound
}
func receiverErrorLiteralR01(g *ast.IfStmt, f factFunction) bool {
	if g.Init != nil || g.Else != nil {
		return false
	}
	f.decl = &ast.FuncDecl{Body: g.Body}
	return delegationErrorLiteral(f)
}
func receiverCounterexampleR01(p *ReceiverReplayProofR01) *ReceiverReplayCounterexampleR01 {
	inputs := []string{"ticket", " ticket ", "ticket ", "", " "}
	payloads := []string{"", " ", "payload", "other"}
	admitted := func(m map[string]string) bool {
		for _, v := range p.Nonempty {
			if v.eval(m) == "" {
				return false
			}
		}
		return true
	}
	// This is abstract string/state evaluation of the admitted grammar,not target execution.
	for _, id1 := range inputs {
		for _, v1 := range payloads {
			for _, id2 := range inputs {
				for _, v2 := range payloads {
					a := map[string]string{p.Identifier.Key: id1, p.Payload.Key: v1}
					b := map[string]string{p.Identifier.Key: id2, p.Payload.Key: v2}
					if !admitted(a) || !admitted(b) || p.Identifier.eval(a) != p.Identifier.eval(b) {
						continue
					}
					state := map[string]string{}
					rk1, wk1 := p.ReadKey.eval(a), p.WriteKey.eval(a)
					if state[rk1] != "" {
						continue
					}
					state[wk1] = p.Marker.eval(a)
					rk2 := p.ReadKey.eval(b)
					if state[rk2] == "" {
						return &ReceiverReplayCounterexampleR01{First: a, Second: b, LogicalIdentifier: p.Identifier.eval(a), FirstReadKey: rk1, FirstWriteKey: wk1, FirstMarker: p.Marker.eval(a), SecondReadKey: rk2, SecondReadValue: state[rk2], BothSourceSuccess: true}
					}
				}
			}
		}
	}
	return nil
}
func analyzeReceiverReplayR01(s Snapshot, function string) *ReceiverReplayProofR01 {
	req, exists := s.Policy.Replays[function]
	if !exists || !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest || req.Normalization != "" && req.Normalization != "trim_space" {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || !strings.Contains(strings.ReplaceAll(ref.Methods["GetArgs"], " ", ""), "map[string][]byte") || ref.Methods["GetState"] == "" || ref.Methods["PutState"] == "" {
		return nil
	}
	x := indexFlows211(s)
	if !delegationSDKStable(x) {
		return nil
	}
	roots := []factFunction{}
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == function {
			roots = append(roots, f)
		}
	}
	if len(roots) != 1 {
		return nil
	}
	root := roots[0]
	method, evidence, ok := receiverRouteR01(x, root)
	if !ok {
		return nil
	}
	a := receiverAnalyzerR01{x: x, dir: sourceDirectoryR04(root.unit.file.Path), evidence: evidence}
	env := map[*ast.Object]receiverValueR01{}
	assigned := map[*ast.Object]bool{}
	p := &ReceiverReplayProofR01{Policy: receiverReplayVersionR01, SourceDigest: s.Digest, ReplayPolicyDigest: Hash(JSON(s.Policy.Replays)), SDKSHA: ref.InterfaceSHA, Function: function, Method: method, Requirement: req, Identifier: receiverValueR01{Kind: "input", Key: req.Identifier, Trim: req.Normalization == "trim_space"}, Nonempty: []receiverValueR01{}, Scope: receiverReplayScopeR01, Assumptions: []string{"All shown calls/evaluations return normally;SDK GetArgs has the pinned map[string][]byte signature.", "Each conditional success has an empty marker read and nil GetState/PutState errors;the read precedes duplicate rejection and both checked writes.", "The two-call counterexample,if present,assumes an initially empty marker view and consistent application of the first call's shown writes;it is not evidence of actual SDK application,commit,rollback or concurrent safety."}}
	phase := 0
	var old, readErr *ast.Ident
	getArgsUsed := false
	for i, stmt := range root.decl.Body.List {
		a.add(root, stmt)
		if phase == 1 {
			g, yes := stmt.(*ast.IfStmt)
			if !yes || g.Init != nil || !replayErrorGuardR04(g, root.unit, readErr) {
				return nil
			}
			phase = 2
			continue
		}
		if phase == 2 {
			g, yes := stmt.(*ast.IfStmt)
			if !yes || !receiverErrorLiteralR01(g, root) {
				return nil
			}
			b, yes := g.Cond.(*ast.BinaryExpr)
			if !yes || b.Op != token.NEQ || !sameID211(b.X, old) {
				return nil
			}
			z, yes := literalString(b.Y)
			if !yes || z != "" {
				return nil
			}
			phase = 3
			continue
		}
		if as, yes := stmt.(*ast.AssignStmt); yes {
			if phase != 0 && phase != 3 || as.Tok != token.DEFINE || len(as.Lhs) == 0 {
				return nil
			}
			if len(as.Lhs) == 2 && len(as.Rhs) == 1 {
				call, yes := as.Rhs[0].(*ast.CallExpr)
				if !yes || phase != 0 {
					return nil
				}
				ns, key, yes := a.read(call, root, env, map[string]bool{})
				if !yes || ns != req.Namespace {
					return nil
				}
				old, yes = replayAssignedIDR04(as, 0)
				if !yes {
					return nil
				}
				readErr, yes = replayAssignedIDR04(as, 1)
				if !yes || old.Obj == readErr.Obj || assigned[old.Obj] || assigned[readErr.Obj] {
					return nil
				}
				assigned[old.Obj] = true
				assigned[readErr.Obj] = true
				p.ReadKey = key
				phase = 1
				continue
			}
			if len(as.Lhs) != len(as.Rhs) {
				return nil
			}
			pending := map[*ast.Object]receiverValueR01{}
			for j, lhs := range as.Lhs {
				id, yes := lhs.(*ast.Ident)
				if !yes || id.Obj == nil || id.Name == "_" || assigned[id.Obj] {
					return nil
				}
				if _, yes := pending[id.Obj]; yes {
					return nil
				}
				var v receiverValueR01
				if get, yes := replayCallR04(as.Rhs[j], 0); yes && sdkCallName(get, root.unit.imports) == "GetArgs" {
					if getArgsUsed || phase != 0 || len(as.Lhs) != 1 {
						return nil
					}
					getArgsUsed = true
					v = receiverValueR01{Kind: "args"}
				} else {
					var yes bool
					v, yes = a.expr(as.Rhs[j], root, env, map[string]bool{})
					if !yes {
						return nil
					}
				}
				pending[id.Obj] = v
			}
			for id, v := range pending {
				assigned[id] = true
				env[id] = v
			}
			continue
		}
		if g, yes := stmt.(*ast.IfStmt); yes {
			if g.Init == nil {
				if phase != 0 && phase != 3 || !receiverErrorLiteralR01(g, root) {
					return nil
				}
				b, yes := g.Cond.(*ast.BinaryExpr)
				if !yes || b.Op != token.EQL {
					return nil
				}
				z, yes := literalString(b.Y)
				if !yes || z != "" {
					return nil
				}
				v, yes := a.expr(b.X, root, env, map[string]bool{})
				if !yes || v.Kind != "input" {
					return nil
				}
				p.Nonempty = append(p.Nonempty, v)
				if v == p.Identifier {
					ev := root.unit.evidence(g)
					p.IdentifierGuard = &ev
				}
				continue
			}
			if phase != 3 && phase != 4 {
				return nil
			}
			as, call, yes := replayAssignedCallR04(g.Init, 1)
			if !yes || sdkCallName(call, root.unit.imports) != "PutState" || len(call.Args) != 3 {
				return nil
			}
			er, yes := replayAssignedIDR04(as, 0)
			if !yes || !replayErrorGuardR04(g, root.unit, er) {
				return nil
			}
			ns, yes := literalString(call.Args[0])
			if !yes || ns == "" {
				return nil
			}
			key, yes := a.expr(call.Args[1], root, env, map[string]bool{})
			if !yes || key.Kind == "args" {
				return nil
			}
			value, yes := a.expr(call.Args[2], root, env, map[string]bool{})
			if !yes || value.Kind == "args" {
				return nil
			}
			if phase == 3 {
				if ns == req.Namespace || key != p.Identifier || value.Kind != "input" || value.Key == req.Identifier {
					return nil
				}
				p.Payload = value
				phase = 4
			} else {
				if ns != req.Namespace {
					return nil
				}
				p.WriteKey = key
				p.Marker = value
				p.MarkerWrite = root.unit.evidence(call)
				phase = 5
			}
			continue
		}
		if ret, yes := stmt.(*ast.ReturnStmt); yes {
			if phase != 5 || i != len(root.decl.Body.List)-1 || len(ret.Results) != 1 {
				return nil
			}
			success, yes := replayCallR04(ret.Results[0], 1)
			if !yes || !replaySDKFunctionR04(success, root.unit, "Success") {
				return nil
			}
			bytes, yes := replayCallR04(success.Args[0], 1)
			if !yes {
				return nil
			}
			arr, yes := bytes.Fun.(*ast.ArrayType)
			if !yes || arr.Len != nil || !namedBuiltinR03(arr.Elt, "byte") {
				return nil
			}
			v, yes := a.expr(bytes.Args[0], root, env, map[string]bool{})
			if !yes || v != p.Payload {
				return nil
			}
			phase = 6
			continue
		}
		return nil
	}
	if phase != 6 {
		return nil
	}
	nonempty := p.Marker.Kind == "literal" && p.Marker.Literal != ""
	for _, v := range p.Nonempty {
		if p.Marker == v {
			nonempty = true
		}
	}
	if p.ReadKey == p.Identifier && p.WriteKey == p.Identifier && nonempty {
		p.SourceStatus = "GUARD_AND_MARKER_PRESENT"
	} else {
		p.Counterexample = receiverCounterexampleR01(p)
		if p.Counterexample == nil {
			return nil
		}
		p.SourceStatus = "DECLARED_GUARD_MISSING"
	}
	p.Locals = map[string]receiverValueR01{}
	for id, v := range env {
		p.Locals[id.Name] = v
	}
	names := []string{}
	for name, v := range p.Locals {
		if v == p.Identifier {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		p.IdentifierLocal = names[0]
	}
	if p.Locals[req.Identifier] == p.Identifier {
		p.IdentifierLocal = req.Identifier
	}
	p.Evidence = a.evidence
	for _, e := range p.Evidence {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	p.ID = "rr_" + Hash(JSON(p))[:32]
	return p
}
func receiverReplayCanonicalR01(s Snapshot, p *ReceiverReplayProofR01) bool {
	if p == nil {
		return false
	}
	actual := analyzeReceiverReplayR01(s, p.Function)
	return actual != nil && string(JSON(actual)) == string(JSON(p))
}
