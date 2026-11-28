package audit

import (
	"go/ast"
	"go/token"
)

const replayDelegationVersion = "business-replay-delegation/1.1"
const replayDelegationScope = "Bounded supplied-source analysis: canonical one-method Contract dispatch, at most four callee declarations including the protected target, pure return-call intermediates, distinct GetArgs string inputs, immutable local aliases, checked marker read and duplicate rejection before checked business/constant-marker writes. Normal calls/returns, successful SDK operations and a consistent chosen read view are assumptions. Key alignment proves this source shape only; no target execution, external/deployed reachability, credential trust, ledger application/commit/rollback, concurrent replay safety or tested-fix approval. Other shapes remain unsupported."

type ReplayDelegationProof struct {
	Operations           []NestedSDKOperation `json:"nested_sdk_operations,omitempty"`
	EmptyIdentifierGuard *Evidence            `json:"empty_identifier_guard,omitempty"`
	ID                   string               `json:"proof_id"`
	Policy               string               `json:"policy"`
	Actor                string               `json:"actor"`
	SourceDigest         string               `json:"source_digest"`
	PolicyDigest         string               `json:"replay_policy_digest"`
	SDKSHA               string               `json:"sdk_interface_sha256"`
	Method               string               `json:"method"`
	Function             string               `json:"function"`
	Inputs               map[string]string    `json:"parameter_input_keys"`
	IdentifierKey        string               `json:"identifier_input_key"`
	Aliases              map[string]string    `json:"immutable_alias_input_keys"`
	ReadKey              string               `json:"marker_read_input_key"`
	WriteKey             string               `json:"marker_write_input_key"`
	Marker               string               `json:"marker_constant"`
	MarkerInputKey       string               `json:"marker_value_input_key,omitempty"`
	Evidence             []Evidence           `json:"source_evidence"`
	Assumptions          []string             `json:"assumptions"`
	Scope                string               `json:"scope"`
}
type delegationValue struct{ kind, key string }

func delegationResponse(f factFunction) bool {
	r := f.decl.Type.Results
	if r == nil || len(r.List) != 1 || len(r.List[0].Names) != 0 {
		return false
	}
	sel, ok := r.List[0].Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Response" {
		return false
	}
	p, ok := sel.X.(*ast.Ident)
	return ok && p.Obj == nil && f.unit.imports[p.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
}
func delegationParameters(f factFunction) ([]*ast.Ident, []string, bool) {
	if f.decl.Type.TypeParams != nil || f.decl.Type.Params == nil {
		return nil, nil, false
	}
	ids := []*ast.Ident{}
	kinds := []string{}
	for _, field := range f.decl.Type.Params.List {
		kind := ""
		if namedBuiltinR03(field.Type, "string") {
			kind = "string"
		}
		if m, ok := field.Type.(*ast.MapType); ok && namedBuiltinR03(m.Key, "string") {
			if a, ok := m.Value.(*ast.ArrayType); ok && a.Len == nil && namedBuiltinR03(a.Elt, "byte") {
				kind = "args"
			}
		}
		if kind == "" || len(field.Names) == 0 {
			return nil, nil, false
		}
		for _, id := range field.Names {
			if id.Obj == nil || id.Name == "_" {
				return nil, nil, false
			}
			ids = append(ids, id)
			kinds = append(kinds, kind)
		}
	}
	return ids, kinds, true
}
func delegationReturn(f factFunction) (*ast.CallExpr, bool) {
	if f.decl.Body == nil || len(f.decl.Body.List) != 1 {
		return nil, false
	}
	r, ok := f.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil, false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	return c, ok && !c.Ellipsis.IsValid()
}
func delegationOrigin(e ast.Expr, env map[*ast.Object]delegationValue) (delegationValue, bool) {
	if id, ok := e.(*ast.Ident); ok && id.Obj != nil {
		v, ok := env[id.Obj]
		return v, ok
	}
	c, ok := replayCallR04(e, 1)
	if !ok || !namedBuiltinR03(c.Fun, "string") {
		return delegationValue{}, false
	}
	idx, ok := c.Args[0].(*ast.IndexExpr)
	if !ok {
		return delegationValue{}, false
	}
	v, ok := delegationOrigin(idx.X, env)
	if !ok || v.kind != "args" {
		return delegationValue{}, false
	}
	key, ok := literalString(idx.Index)
	return delegationValue{"string", key}, ok && key != ""
}
func delegationErrorLiteral(f factFunction) bool {
	c, ok := delegationReturn(f)
	if !ok || len(c.Args) != 1 || !replaySDKFunctionR04(c, f.unit, "Error") {
		return false
	}
	_, ok = literalString(c.Args[0])
	return ok
}
func delegationSDKStable(x *flowIndex211) bool {
	if x == nil || x.names["error"] != 0 {
		return false
	}
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == "init" {
			return false
		}
	}
	for _, u := range x.units {
		for _, decl := range u.tree.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, spec := range g.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok || len(v.Names) != 1 || v.Names[0].Name != "_" || !inertBlankInitializer(u, v.Names[0]) {
					return false
				}
			}
		}
		for alias := range u.imports {
			if x.names[alias] != 0 {
				return false
			}
		}
		stable := true
		ast.Inspect(u.tree, func(n ast.Node) bool {
			// An uploaded program may replace the SDK instance even outside this route.
			a, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, e := range a.Lhs {
				if sel, ok := e.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Obj == nil && u.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
						stable = false
					}
				}
			}
			return true
		})
		if !stable {
			return false
		}
	}
	return true
}
func delegationRoute(x *flowIndex211, target factFunction, req ReplayRequirement) (map[*ast.Object]delegationValue, string, []Evidence, bool) {
	env, method, evidence, ok := delegationArgumentRoute(x, target)
	params, _, valid := delegationParameters(target)
	if !ok || !valid || len(params) != 2 {
		return nil, "", nil, false
	}
	idKey, payloadKey := "", ""
	for _, p := range params {
		if p.Name == req.Identifier {
			idKey = env[p.Obj].key
		} else {
			payloadKey = env[p.Obj].key
		}
	}
	if idKey == "" || payloadKey == "" || payloadKey == idKey {
		return nil, "", nil, false
	}
	return env, method, evidence, true
}

func delegationArgumentRoute(x *flowIndex211, target factFunction) (map[*ast.Object]delegationValue, string, []Evidence, bool) {
	routers := []factFunction{}
	for _, f := range x.allFunctions {
		if f.decl.Name.Name == "InvokeContract" {
			routers = append(routers, f)
		}
	}
	if len(routers) != 1 {
		return nil, "", nil, false
	}
	router := routers[0]
	if router.decl.Recv == nil || !delegationResponse(router) || sourceDirectoryR04(router.unit.file.Path) != sourceDirectoryR04(target.unit.file.Path) {
		return nil, "", nil, false
	}
	params, kinds, ok := delegationParameters(router)
	if !ok || len(params) != 1 || kinds[0] != "string" || len(router.decl.Body.List) != 1 {
		return nil, "", nil, false
	}
	sw, ok := router.decl.Body.List[0].(*ast.SwitchStmt)
	if !ok || sw.Init != nil || !sameID211(sw.Tag, params[0]) || len(sw.Body.List) != 2 {
		return nil, "", nil, false
	}
	var invoke *ast.CallExpr
	method := ""
	defaultFound := false
	evidence := []Evidence{router.unit.evidence(router.decl)}
	for _, stmt := range sw.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok || len(cc.Body) != 1 {
			return nil, "", nil, false
		}
		f := router
		f.decl = &ast.FuncDecl{Type: router.decl.Type, Body: &ast.BlockStmt{List: cc.Body}}
		if len(cc.List) == 0 {
			if defaultFound || !delegationErrorLiteral(f) {
				return nil, "", nil, false
			}
			defaultFound = true
			continue
		}
		if len(cc.List) != 1 || invoke != nil {
			return nil, "", nil, false
		}
		method, ok = literalString(cc.List[0])
		if !ok || method == "" {
			return nil, "", nil, false
		}
		invoke, ok = delegationReturn(f)
		if !ok || len(invoke.Args) != 1 {
			return nil, "", nil, false
		}
		get, ok := replayCallR04(invoke.Args[0], 0)
		if !ok || sdkCallName(get, router.unit.imports) != "GetArgs" {
			return nil, "", nil, false
		}
	}
	if invoke == nil || !defaultFound {
		return nil, "", nil, false
	}
	receiver := replayReceiverType(router.decl)
	receiverMethods := map[string]int{}
	receiverTypeFound := false
	for _, u := range x.units {
		for _, d := range u.tree.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, sp := range g.Specs {
				t, ok := sp.(*ast.TypeSpec)
				if !ok || t.Name.Name != receiver {
					continue
				}
				st, ok := t.Type.(*ast.StructType)
				if receiverTypeFound || t.Assign.IsValid() || !ok || len(st.Fields.List) != 0 || sourceDirectoryR04(u.file.Path) != sourceDirectoryR04(router.unit.file.Path) {
					return nil, "", nil, false
				}
				receiverTypeFound = true
			}
		}
	}
	if !receiverTypeFound {
		return nil, "", nil, false
	}
	for _, f := range x.allFunctions {
		if f.decl.Recv == nil || replayReceiverType(f.decl) != receiver {
			continue
		}
		receiverMethods[f.decl.Name.Name]++
		if f.decl.Name.Name == "InvokeContract" {
			continue
		}
		if f.decl.Name.Name != "InitContract" && f.decl.Name.Name != "UpgradeContract" {
			return nil, "", nil, false
		}
		ps, _, ok := delegationParameters(f)
		c, cOK := delegationReturn(f)
		if !ok || len(ps) != 0 || !delegationResponse(f) || !cOK || len(c.Args) != 1 || !replaySDKFunctionR04(c, f.unit, "Success") || !namedBuiltinR03(c.Args[0], "nil") {
			return nil, "", nil, false
		}
	}
	if receiver == "" || receiver == "?" || receiverMethods["InvokeContract"] != 1 || receiverMethods["InitContract"] != 1 || receiverMethods["UpgradeContract"] != 1 {
		return nil, "", nil, false
	}
	values := []delegationValue{{kind: "args"}}
	caller := router
	seen := map[string]bool{}
	for depth := 0; depth < 4; depth++ {
		id, ok := invoke.Fun.(*ast.Ident)
		if !ok || id.Obj != nil && id.Obj.Kind != ast.Fun || seen[id.Name] || len(x.functions[id.Name]) != 1 {
			return nil, "", nil, false
		}
		seen[id.Name] = true
		f := x.functions[id.Name][0]
		if sourceDirectoryR04(f.unit.file.Path) != sourceDirectoryR04(caller.unit.file.Path) || !delegationResponse(f) {
			return nil, "", nil, false
		}
		ps, ks, ok := delegationParameters(f)
		if !ok || len(ps) != len(values) {
			return nil, "", nil, false
		}
		env := map[*ast.Object]delegationValue{}
		for i, p := range ps {
			if ks[i] != values[i].kind {
				return nil, "", nil, false
			}
			env[p.Obj] = values[i]
		}
		evidence = append(evidence, f.unit.evidence(f.decl))
		if f.decl == target.decl {
			return env, method, evidence, true
		}
		invoke, ok = delegationReturn(f)
		if !ok {
			return nil, "", nil, false
		}
		next := []delegationValue{}
		for _, arg := range invoke.Args {
			v, ok := delegationOrigin(arg, env)
			if !ok {
				return nil, "", nil, false
			}
			next = append(next, v)
		}
		values = next
		caller = f
	}
	return nil, "", nil, false
}
func delegationWrite(stmt ast.Stmt, f factFunction, env map[*ast.Object]delegationValue) (*ast.CallExpr, string, delegationValue, ast.Expr, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init == nil {
		return nil, "", delegationValue{}, nil, false
	}
	a, c, ok := replayAssignedCallR04(g.Init, 1)
	if !ok || len(c.Args) != 3 || sdkCallName(c, f.unit.imports) != "PutState" {
		return nil, "", delegationValue{}, nil, false
	}
	er, ok := replayAssignedIDR04(a, 0)
	if !ok || !replayErrorGuardR04(g, f.unit, er) {
		return nil, "", delegationValue{}, nil, false
	}
	ns, ok := literalString(c.Args[0])
	key, kOK := delegationOrigin(c.Args[1], env)
	return c, ns, key, c.Args[2], ok && ns != "" && kOK && key.kind == "string"
}
func checkDelegatedReplay(s Snapshot, f factFunction, req ReplayRequirement) *BusinessCheck {
	if c := checkDelegatedReplayMode(s, f, req, false); c != nil {
		return c
	}
	return checkDelegatedReplayMode(s, f, req, true)
}
func checkDelegatedReplayMode(s Snapshot, f factFunction, req ReplayRequirement, nested bool) *BusinessCheck {
	if !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest || s.Policy.Replays[f.decl.Name.Name] != req {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return nil
	}
	x := indexFlows211(s)
	if !delegationSDKStable(x) || len(x.functions[f.decl.Name.Name]) != 1 {
		return nil
	}
	// Use one index for the proof: ast.Object identities are local to its parse.
	f = x.functions[f.decl.Name.Name][0]
	env, method, evidence, ok := delegationRoute(x, f, req)
	if !ok {
		return nil
	}
	inputs := map[string]string{}
	for id, v := range env {
		inputs[id.Name] = v.key
	}
	identifierKey := inputs[req.Identifier]
	aliases := map[string]string{}
	body := f.decl.Body.List
	i := 0
	for i < len(body) {
		a, ok := body[i].(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			break
		}
		lhs, ok := replayAssignedIDR04(a, 0)
		rhs, rOK := a.Rhs[0].(*ast.Ident)
		if !ok || !rOK || env[lhs.Obj].kind != "" {
			break
		}
		v, ok := env[rhs.Obj]
		if !ok || v.kind != "string" {
			break
		}
		env[lhs.Obj] = v
		aliases[lhs.Name] = v.key
		evidence = append(evidence, f.unit.evidence(a))
		i++
		if i > 4 {
			return nil
		}
	}
	var emptyGuard *Evidence
	if nested && i < len(body) && nestedEmptyIdentifierGuard(body[i], f, env, identifierKey) {
		ev := f.unit.evidence(body[i])
		emptyGuard = &ev
		evidence = append(evidence, ev)
		i++
	}
	if len(body)-i != 6 {
		return nil
	}
	a, read, ok := replayAssignedCallR04(body[i], 2)
	if !ok {
		return nil
	}
	var readOp *NestedSDKOperation
	var ns string
	var nOK, kOK bool
	var key delegationValue
	if nested {
		readOp, ok = nestedSDKCall(x, f, read, env, "GetState", map[*ast.FuncDecl]bool{f.decl: true}, 0)
		if !ok || readOp.ErrorFlow != "PROPAGATED" {
			return nil
		}
		ns, nOK = readOp.Arguments[0].Value, readOp.Arguments[0].Kind == "literal"
		key = delegationValue{readOp.Arguments[1].Kind, readOp.Arguments[1].Value}
		kOK = key.kind == "string"
	} else {
		if sdkCallName(read, f.unit.imports) != "GetState" || len(read.Args) != 2 {
			return nil
		}
		ns, nOK = literalString(read.Args[0])
		key, kOK = delegationOrigin(read.Args[1], env)
	}
	old, oOK := replayAssignedIDR04(a, 0)
	er, eOK := replayAssignedIDR04(a, 1)
	if !nOK || ns != req.Namespace || !kOK || key.kind != "string" || !oOK || !eOK || old.Obj == er.Obj {
		return nil
	}
	g, ok := body[i+1].(*ast.IfStmt)
	if !ok || g.Init != nil || !replayErrorGuardR04(g, f.unit, er) {
		return nil
	}
	dup, ok := body[i+2].(*ast.IfStmt)
	if !ok || dup.Init != nil || dup.Else != nil {
		return nil
	}
	cond, ok := dup.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !sameID211(cond.X, old) {
		return nil
	}
	empty, ok := literalString(cond.Y)
	if !ok || empty != "" {
		return nil
	}
	df := f
	df.decl = &ast.FuncDecl{Type: f.decl.Type, Body: dup.Body}
	if !delegationErrorLiteral(df) {
		return nil
	}
	var bw, mw *ast.CallExpr
	var bval, mkey delegationValue
	var marker string
	var markerInputKey string
	operations := []NestedSDKOperation(nil)
	if nested {
		business, bok := nestedCheckedWrite(body[i+3], f, x, env)
		mark, mok := nestedCheckedWrite(body[i+4], f, x, env)
		if !bok || !mok || (business.ErrorFlow != "PROPAGATED" && mark.ErrorFlow != "PROPAGATED") {
			return nil
		}
		ba, ma := business.Arguments, mark.Arguments
		if ba[0].Kind != "literal" || ba[0].Value == "" || ba[0].Value == req.Namespace || ba[1].Kind != "string" || ba[1].Value != identifierKey || ba[2].Kind != "string" || ba[2].Value == identifierKey {
			return nil
		}
		if ma[0].Kind != "literal" || ma[0].Value != req.Namespace || ma[1].Kind != "string" {
			return nil
		}
		switch {
		case ma[2].Kind == "literal":
			marker = ma[2].Value
		case ma[2] == ba[2]:
			// The admitted business value reaches the marker unchanged. The
			// already verified target body checks only the identifier for emptiness.
			markerInputKey = ma[2].Value
		default:
			return nil
		}
		bval = delegationValue{ba[2].Kind, ba[2].Value}
		mkey = delegationValue{ma[1].Kind, ma[1].Value}
		readOp.Evidence = append(readOp.Evidence, f.unit.evidence(g))
		operations = []NestedSDKOperation{*readOp, *business, *mark}
		for _, op := range operations {
			evidence = append(evidence, op.Evidence...)
		}
	} else {
		var bns, mns string
		var bkey delegationValue
		var bvalue, mvalue ast.Expr
		bw, bns, bkey, bvalue, ok = delegationWrite(body[i+3], f, env)
		if !ok || bns == req.Namespace || bkey.key != identifierKey {
			return nil
		}
		bval, ok = delegationOrigin(bvalue, env)
		if !ok || bval.kind != "string" || bval.key == identifierKey {
			return nil
		}
		mw, mns, mkey, mvalue, ok = delegationWrite(body[i+4], f, env)
		if !ok || mns != req.Namespace {
			return nil
		}
		marker, ok = literalString(mvalue)
		if !ok {
			return nil
		}
	}
	ret, ok := body[i+5].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	success, ok := replayCallR04(ret.Results[0], 1)
	if !ok || !replaySDKFunctionR04(success, f.unit, "Success") {
		return nil
	}
	bytes, ok := replayCallR04(success.Args[0], 1)
	if !ok {
		return nil
	}
	slice, ok := bytes.Fun.(*ast.ArrayType)
	if !ok || slice.Len != nil || !namedBuiltinR03(slice.Elt, "byte") {
		return nil
	}
	value, ok := delegationOrigin(bytes.Args[0], env)
	if !ok || value != bval {
		return nil
	}
	if nested {
		evidence = append(evidence, f.unit.evidence(read), f.unit.evidence(g), f.unit.evidence(dup), f.unit.evidence(ret))
	} else {
		evidence = append(evidence, f.unit.evidence(read), f.unit.evidence(g), f.unit.evidence(dup), f.unit.evidence(bw), f.unit.evidence(mw), f.unit.evidence(ret))
	}
	version, scope := replayDelegationVersion, replayDelegationScope
	if nested {
		version, scope = nestedReplayVersion, nestedReplayScope
	}
	name := f.decl.Name.Name
	c := BusinessCheck{ToolVersion: version, ID: "b_" + Hash([]byte(version + "/" + s.Digest + "/replay/" + name))[:32], Kind: "BIZ-R01", Function: name, Requirement: req, SourceStatus: "GUARD_AND_MARKER_PRESENT", Status: "SOURCE_ONLY", Scope: scope, Observations: evidence, Checks: []string{}}
	ev := f.unit.evidence(f.decl)
	c.Evidence = &ev
	proof := &ReplayDelegationProof{Policy: version, Actor: "HOST_BOUNDED_SOURCE_VERIFIER", SourceDigest: s.Digest, PolicyDigest: Hash(JSON(s.Policy.Replays)), SDKSHA: ref.InterfaceSHA, Method: method, Function: name, Inputs: inputs, ReadKey: key.key, WriteKey: mkey.key, Marker: marker, Evidence: evidence, Assumptions: []string{"Normal source calls/returns and SDK operations return nil errors.", "Chosen consistent marker view applies prior successful writes between two calls; not a real SDK or ledger observation."}, Scope: replayDelegationScope}
	proof.Scope = scope
	proof.Operations = operations
	proof.MarkerInputKey = markerInputKey
	proof.EmptyIdentifierGuard = emptyGuard
	proof.IdentifierKey = identifierKey
	proof.Aliases = aliases
	proof.ID = "rd_" + Hash(JSON(proof))[:32]
	c.Delegation = proof
	c.ReplayConditions = buildReplayAttemptConditions(c, old.Name)
	if key.key != identifierKey || mkey.key != identifierKey {
		c.SourceStatus = "DECLARED_GUARD_MISSING"
		c.Causes = append(c.Causes, replayCause(s, c, "REPLAY_IDENTIFIER_KEY_MISMATCH", "Marker reads/writes do not both follow the declared identifier input; duplicate rejection can follow a different payload instead.", "BIND_MARKER_KEYS_TO_IDENTIFIER", &ev))
	}
	if markerInputKey != "" {
		c.SourceStatus = "DECLARED_GUARD_MISSING"
		c.Causes = append(c.Causes, replayCause(s, c, nestedMarkerInputCause,
			"The marker depends on the unchecked business value, which may be empty. The declared policy requires a nonempty marker.", "WRITE_NONEMPTY_MARKER", &operations[2].SDKCall))
	} else if marker == "" {
		c.SourceStatus = "DECLARED_GUARD_MISSING"
		c.Causes = append(c.Causes, replayCause(s, c, "EMPTY_MARKER_WRITE", "The checked marker write supplies an empty string, while duplicate rejection requires a nonempty prior marker.", "WRITE_NONEMPTY_MARKER", &ev))
	}
	if nested && operations[2].Discard != nil {
		c.SourceStatus = "DECLARED_GUARD_MISSING"
		c.Causes = append(c.Causes, replayCause(s, c, nestedMarkerErrorCause,
			"The marker-write wrapper discards the SDK error and returns nil. The caller therefore does not enforce the declared checked marker write.", "PROPAGATE_MARKER_WRITE_ERROR", operations[2].Discard))
	}
	c.Origin237 = replayOrigin237(s, c)
	return &c
}
func delegatedReplayCanonical(s Snapshot, c BusinessCheck) bool {
	if c.Delegation == nil {
		return c.ToolVersion != replayDelegationVersion && c.ToolVersion != nestedReplayVersion
	}
	x := indexFlows211(s)
	if x == nil || len(x.functions[c.Function]) != 1 {
		return false
	}
	expected := checkDelegatedReplay(s, x.functions[c.Function][0], c.Requirement)
	if expected == nil {
		return false
	}
	normalize := func(v BusinessCheck) BusinessCheck {
		v.Proposal = nil
		v.ReplayPreconditions = nil
		v.Status = ""
		v.Checks = nil
		v.QualityClaims227 = nil
		v.MarkerAdvice222 = nil
		return v
	}
	return Hash(JSON(normalize(c))) == Hash(JSON(normalize(*expected)))
}

func delegatedReplayMarkerSource(s Snapshot, c BusinessCheck, f factFunction) (*ast.CallExpr, map[string]*ast.Ident, bool) {
	if c.ToolVersion == nestedReplayVersion || c.Delegation == nil || !delegatedReplayCanonical(s, c) || c.Evidence == nil || f.decl == nil || string(JSON(f.unit.evidence(f.decl))) != string(JSON(c.Evidence)) {
		return nil, nil, false
	}
	params, _, ok := stringParams227(f)
	if !ok {
		return nil, nil, false
	}
	var write *ast.CallExpr
	for _, stmt := range f.decl.Body.List {
		if a, ok := stmt.(*ast.AssignStmt); ok && len(a.Lhs) == 1 {
			if id, ok := a.Lhs[0].(*ast.Ident); ok && c.Delegation.Aliases[id.Name] != "" {
				params[id.Name] = id
			}
		}
		g, ok := stmt.(*ast.IfStmt)
		if !ok || g.Init == nil {
			continue
		}
		_, call, ok := replayAssignedCallR04(g.Init, 1)
		if !ok || len(call.Args) != 3 || sdkCallName(call, f.unit.imports) != "PutState" {
			continue
		}
		ns, ok := literalString(call.Args[0])
		if ok && ns == c.Requirement.Namespace {
			if write != nil {
				return nil, nil, false
			}
			write = call
		}
	}
	return write, params, write != nil
}

func delegatedReplayMarkerDomain(s Snapshot, c BusinessCheck, f factFunction) *MarkerInputDomain222 {
	write, params, ok := delegatedReplayMarkerSource(s, c, f)
	if !ok {
		return nil
	}
	inputs := map[string]string{}
	for name := range params {
		inputs[name] = ""
	}
	return &MarkerInputDomain222{Policy: replayDelegationVersion, SourceDigest: s.Digest, Function: f.unit.evidence(f.decl), MarkerWrite: f.unit.evidence(write), Status: "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL", AdmittedInputs: inputs, Scope: replayDelegationScope}
}

func delegatedReplayIdentifierName(c BusinessCheck, name string) bool {
	if c.Delegation == nil {
		return false
	}
	key := c.Delegation.Inputs[name]
	if key == "" {
		key = c.Delegation.Aliases[name]
	}
	return key != "" && key == c.Delegation.IdentifierKey
}
