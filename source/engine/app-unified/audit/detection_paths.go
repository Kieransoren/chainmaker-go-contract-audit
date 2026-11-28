package audit

import (
	"go/ast"
	"go/token"
	"path"
	"reflect"
	"strconv"
)

// SecurityPath describes an entry-bound source observation. The runtime condition
// remains unresolved for cross-contract calls even when the source order is known.
type SecurityPath struct {
	FindingID       string                   `json:"finding_id"`
	Category        string                   `json:"category"`
	Entry           string                   `json:"entry"`
	EntryBindingID  string                   `json:"entry_binding_id,omitempty"`
	Status          string                   `json:"status"`
	SDKVersion      string                   `json:"sdk_version,omitempty"`
	SDKInterfaceSHA string                   `json:"sdk_interface_sha256,omitempty"`
	Route           []Evidence               `json:"route"`
	Effects         []Evidence               `json:"effects"`
	Authorities     []AuthorityBinding       `json:"authorities,omitempty"`
	StoreRole       *StoreRoleProof          `json:"storemap_role,omitempty"`
	ReentryState    *ReentryStateObservation `json:"reentry_state,omitempty"`
}

// Verify interfaces for the source path rules without inheriting version-
// specific behavior assumed by the legacy semantic and replay proofs.
func detectionSDK(ref SDKReference) SDKReference {
	if ref.Status != "DECLARED_VERSION_NOT_AVAILABLE" {
		return ref
	}
	var (
		schema immutableSDKSchema199
		digest string
	)
	switch ref.DeclaredVersion {
	case "v2.3.2":
		schema = embeddedSDKSchema232()
		digest = "8c379fdea162bcc97ca9e9a3d17679b1e2d3647a24306c5bb776a2e78bbe4f96"
	case "v2.3.3":
		// The v2.3.3 and v2.3.4 interface files are byte-identical.
		schema = embeddedSDKSchema199()
		digest = "4348db60ae76133e972ff05a465ba281f05e1ed36c906636ff09110e3e052a23"
	case "v2.3.5":
		schema = embeddedSDKSchema235()
		digest = "b92a07886ff5b884677ae3171c245aa7b4c58c60ddaee58fb58129da46f1765f"
	}
	if schema.valid && schema.digest == digest {
		ref.Status, ref.InterfaceSHA = "DECLARED_VERSION_MATCH", schema.digest
		ref.Methods = make(map[string]string, len(schema.methods))
		for name, signature := range schema.methods {
			ref.Methods[name] = signature
		}
	}
	return ref
}

func detectionSDKForSnapshot(s Snapshot) SDKReference {
	return detectionSDKForRules(s, RuleVersion)
}

func detectionSDKForRules(s Snapshot, ruleset string) SDKReference {
	ref := detectionSDK(sdkReference(s))
	match240 := ref.DeclaredVersion == "v2.4.0" && ruleset != legacyDetectionRulesR09
	match2310 := ref.DeclaredVersion == "v2.3.10" && supportsSDK2310(ruleset)
	match236 := ref.DeclaredVersion == "v2.3.6" && usesRulesR26(ruleset)
	match239 := ref.DeclaredVersion == "v2.3.9" && usesRulesR45(ruleset)
	match238 := ref.DeclaredVersion == "v2.3.8" && usesRulesR57(ruleset)
	if ref.Status == "DECLARED_VERSION_NOT_AVAILABLE" && (match240 || match2310 || match236 || match239 || match238 || (ref.DeclaredVersion == sdk230Version && usesSDK230Rules(ruleset))) {
		if sdk := pinnedPackageSDKInterface(s, ref.DeclaredVersion); sdk != nil {
			ref.Status, ref.InterfaceSHA, ref.Methods = "DECLARED_VERSION_MATCH", sdk.InterfaceSHA, sdk.Methods
		} else if ref.DeclaredVersion == sdk230Version && usesSDK230Rules(ruleset) {
			ref = declaredSDK230Source(s, ref)
		}
	}
	return ref
}

func staticStageCompleted(q *QualityReport) bool {
	switch q.Execution {
	case "COMPLETE", "RULES_ONLY", "MOCK":
		return true
	}
	for _, stage := range q.Stages {
		if stage.Name == "static" && stage.Status == "COMPLETE" {
			return true
		}
	}
	return false
}

func usesStoreRoleConditions(ruleset string) bool {
	return usesRulesR26(ruleset) || ruleset == legacyDetectionRulesR25 || ruleset == legacyDetectionRulesR24 || ruleset == legacyDetectionRulesR23 || ruleset == legacyDetectionRulesR22 || ruleset == legacyDetectionRulesR21
}

func validSecurityPathProjection(s Snapshot, r Report, packageStaticCompleted bool) bool {
	q := r.Quality
	if len(q.SecurityPaths) == 0 && !packageStaticCompleted && !staticStageCompleted(q) && q.StaticOverflow == 0 && len(q.ObjectRoleEchoes) == 0 {
		return true
	}
	expected := scan(s, r.RulesetVersion)
	if (len(expected.SecurityPaths) != 0 || len(q.SecurityPaths) != 0) && !reflect.DeepEqual(expected.SecurityPaths, q.SecurityPaths) {
		return false
	}
	if usesStoreRoleConditions(r.RulesetVersion) {
		fields := storeRoleSourcePreconditions(expected)
		for _, finding := range r.Findings {
			if text, ok := fields[FindingID(finding)]; ok && (text == "" || finding.Preconditions != text) {
				return false
			}
		}
	}
	return validObjectRoleEchoes(expected, s, r.RulesetVersion, q.ObjectRoleEchoes) &&
		(!usesObjectRoleReasons(r.RulesetVersion) || validObjectRoleReasons(expected, r.Findings))
}

type detectionValue struct {
	value      string
	known      bool
	object     *ast.Object
	definition token.Pos
}

type detectionEffect struct {
	method      string
	owner       ruleFunction
	call        *ast.CallExpr
	keys        []detectionValue
	guarded     bool
	authorities []detectionAuthority
}

func detectionEvidence(p parsed, n ast.Node) Evidence {
	a, b := p.set.Position(n.Pos()), p.set.Position(n.End())
	return Evidence{p.f.Path, a.Offset, b.Offset, a.Line, b.Line, string(p.f.Data[a.Offset:b.Offset])}
}

func detectionString(expr ast.Expr, values map[*ast.Object]detectionValue) detectionValue {
	switch n := expr.(type) {
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			v, err := strconv.Unquote(n.Value)
			return detectionValue{value: v, known: err == nil}
		}
	case *ast.Ident:
		return values[n.Obj]
	case *ast.ParenExpr:
		return detectionString(n.X, values)
	}
	return detectionValue{}
}

// Follow calls with a statically identified local declaration and only bind
// arguments whose string values are known along this route.
func detectionArgs(fn *ast.FuncDecl, call *ast.CallExpr, values map[*ast.Object]detectionValue) (map[*ast.Object]detectionValue, bool) {
	if call.Ellipsis.IsValid() || fn.Type.TypeParams != nil || fn.Type.Params.NumFields() != len(call.Args) {
		return nil, false
	}
	next := map[*ast.Object]detectionValue{}
	i := 0
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			next[name.Obj] = detectionString(call.Args[i], values)
			i++
		}
	}
	return next, i == len(call.Args)
}

func detectionKeys(method string) int {
	switch method {
	case "GetState", "GetStateByte", "PutState", "PutStateByte", "DelState":
		return 2
	case "GetStateFromKey", "GetStateFromKeyByte", "PutStateFromKey", "PutStateFromKeyByte", "DelStateFromKey":
		return 1
	}
	return 0
}

func detectionRead(method string) bool {
	switch method {
	case "GetState", "GetStateByte", "GetStateFromKey", "GetStateFromKeyByte":
		return true
	}
	return false
}

func detectionWrite(method string) bool {
	return detectionKeys(method) != 0 && !detectionRead(method)
}

func detectionSameKeys(a, b []detectionValue) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for i, k := range a {
		if (!k.known && k.object == nil) || k != b[i] {
			return false
		}
	}
	return true
}

type detectionTrace struct {
	stringTransforms bool
	readOnlyBranches bool
	effects          []detectionEffect
	route            []Evidence
	stack            map[*ast.FuncDecl]bool
	guarded          bool
	authorities      []detectionAuthority
	senderAttributes bool
}

func (t *detectionTrace) sourceGuard(owner ruleFunction, call *ast.CallExpr, values map[*ast.Object]detectionValue) (bool, []detectionAuthority, bool) {
	info, found := owner.p.guardDefinition(owner.fn, call.Fun)
	if !found || info.fn.Body == nil || !detectionGuardReadOnly(info, t.senderAttributes) {
		return false, nil, false
	}
	if results := info.fn.Type.Results; results == nil || results.NumFields() != 1 {
		return false, nil, false
	} else if name, ok := results.List[0].Type.(*ast.Ident); !ok || name.Name != "error" || name.Obj != nil {
		return false, nil, false
	}
	for _, arg := range call.Args {
		if !numericPure(owner.p, arg) || !pureDetectionTree(arg) {
			return false, nil, false
		}
	}
	bindings, ok := detectionArgs(info.fn, call, values)
	if !ok {
		return false, nil, false
	}
	return !obviousFakeGuard(info), detectionNamedAuthority(info, bindings, t.senderAttributes), true
}

// A branch with a checked failure is traversed on its normal continuation.
// Unsupported control flow or external local calls stop this source proof.
func (t *detectionTrace) body(owner ruleFunction, values map[*ast.Object]detectionValue, guard string, depth int) bool {
	p, fn := owner.p, owner.fn
	if depth > 5 || t.stack[fn] || fn.Body == nil || len(fn.Body.List) > 60 {
		return false
	}
	t.stack[fn] = true
	defer delete(t.stack, fn)
	var pendingError *ast.Ident
	var pendingResponse *ast.Ident
	var pendingAuthority []detectionAuthority
	pendingGuard := false
	for _, stmt := range fn.Body.List {
		var expr ast.Expr
		var lhs []ast.Expr
		switch n := stmt.(type) {
		case *ast.ReturnStmt:
			if len(n.Results) != 1 {
				return len(n.Results) == 0
			}
			return t.expression(owner, n.Results[0], values, guard, depth)
		case *ast.AssignStmt:
			if len(n.Rhs) != 1 || (n.Tok != token.DEFINE && n.Tok != token.ASSIGN) {
				return false
			}
			expr, lhs = n.Rhs[0], n.Lhs
		case *ast.ExprStmt:
			expr = n.X
		case *ast.IfStmt:
			if detectionRejectResponse(n, pendingResponse, p) {
				pendingError, pendingResponse, pendingGuard, pendingAuthority = nil, nil, false, nil
				continue
			}
			if n.Init != nil {
				a, ok := n.Init.(*ast.AssignStmt)
				if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
					return false
				}
				pendingError, _ = a.Lhs[0].(*ast.Ident)
				c, ok := a.Rhs[0].(*ast.CallExpr)
				if !ok || (!p.matchesGuard(fn, c.Fun, guard) && !detectionWrite(sdkCallName(c, p.imports))) {
					return false
				}
				pendingGuard = p.matchesGuard(fn, c.Fun, guard)
				if pendingGuard {
					var ok bool
					pendingGuard, pendingAuthority, ok = t.sourceGuard(owner, c, values)
					if !ok {
						return false
					}
				} else if !t.expression(owner, c, values, guard, depth) {
					return false
				}
			}
			if pendingError == nil || !errorReject(n, pendingError, p.imports) {
				if !t.readOnlyBranches || !readOnlyRejection(p, n, pendingError) {
					return false
				}
				// The extra branch only establishes source order. It cannot
				// complete a pending declared authorization check.
				pendingGuard = false
			}
			t.guarded = t.guarded || pendingGuard
			if pendingGuard {
				t.authorities = append(t.authorities, pendingAuthority...)
			}
			pendingError, pendingResponse, pendingGuard = nil, nil, false
			pendingAuthority = nil
			continue
		default:
			return false
		}

		pendingError, pendingResponse, pendingGuard = nil, nil, false
		pendingAuthority = nil
		assigned := detectionString(expr, values)
		call, isCall := expr.(*ast.CallExpr)
		isGuard := isCall && guard != "" && p.matchesGuard(fn, call.Fun, guard)
		if isGuard {
			var ok bool
			pendingGuard, pendingAuthority, ok = t.sourceGuard(owner, call, values)
			if !ok {
				return false
			}
		} else if !t.expression(owner, expr, values, guard, depth) {
			return false
		}
		for _, target := range lhs {
			id, ok := target.(*ast.Ident)
			if !ok || globalWrite(target, p) {
				return false
			}
			if id.Obj != nil {
				delete(values, id.Obj)
			}
		}
		if len(lhs) == 1 {
			id := lhs[0].(*ast.Ident)
			if id.Obj != nil {
				if !assigned.known && assigned.object == nil && numericPure(p, expr) {
					// Keep the identity of a captured value without guessing
					// a string derived from inputs or evaluating source code.
					assigned = detectionValue{object: id.Obj, definition: stmt.Pos()}
				}
				values[id.Obj] = assigned
			}
		}
		var method string
		if isCall {
			method = sdkCallName(call, p.imports)
		}
		identity := t.readOnlyBranches && detectionIdentityScope(method) != ""
		if identity && len(lhs) == 2 {
			id := lhs[0].(*ast.Ident)
			if id.Obj != nil && id.Name != "_" {
				values[id.Obj] = detectionValue{object: id.Obj, definition: stmt.Pos()}
			}
		}
		if isCall && len(lhs) > 0 && (isGuard || detectionKeys(method) != 0 || identity) {
			pendingError, _ = lhs[len(lhs)-1].(*ast.Ident)
			if pendingError == nil || pendingError.Name == "_" || pendingError.Obj == nil {
				pendingError = nil
			}
		}
		if isCall && len(lhs) == 1 && method == "CallContract" {
			pendingResponse, _ = lhs[0].(*ast.Ident)
			if pendingResponse != nil && (pendingResponse.Name == "_" || pendingResponse.Obj == nil) {
				pendingResponse = nil
			}
		}
	}
	return true
}

func detectionRejectResponse(stmt *ast.IfStmt, response *ast.Ident, p parsed) bool {
	if response == nil || stmt.Init != nil || stmt.Else != nil || len(stmt.Body.List) != 1 {
		return false
	}
	status := func(expression ast.Expr) bool {
		field, ok := expression.(*ast.SelectorExpr)
		return ok && field.Sel.Name == "Status" && sameID211(field.X, response)
	}
	binary, ok := stmt.Cond.(*ast.BinaryExpr)
	const sdkOK = "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.OK"
	if !ok || binary.Op != token.NEQ ||
		!(status(binary.X) && p.symbol(binary.Y) == sdkOK || status(binary.Y) && p.symbol(binary.X) == sdkOK) {
		return false
	}
	ret, ok := stmt.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	if sameID211(ret.Results[0], response) {
		return true
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	return ok && p.symbol(call.Fun) == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk.Error"
}

func detectionGuardReadOnly(guard ruleFunction, senderAttributes bool) bool {
	if guard.fn.Body == nil {
		return false
	}
	pure := true
	ast.Inspect(guard.fn.Body, func(n ast.Node) bool {
		if !pure {
			return false
		}
		switch v := n.(type) {
		case *ast.DeferStmt, *ast.GoStmt, *ast.FuncLit, *ast.BranchStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SendStmt:
			pure = false
		case *ast.CallExpr:
			method := sdkCallName(v, guard.p.imports)
			pure = numericPure(guard.p, v) || detectionRead(method) || method == "GetArgs" ||
				detectionIdentityScope(method) != "" || method == "GetSenderOrgId" ||
				senderAttributes && senderAttributeScope(method) != ""
		}
		return pure
	})
	return pure
}

func (t *detectionTrace) expression(owner ruleFunction, expr ast.Expr, values map[*ast.Object]detectionValue, guard string, depth int) bool {
	p, fn := owner.p, owner.fn
	if !pureDetectionTree(expr) {
		return false
	}
	if numericPure(p, expr) || (t.stringTransforms && pathStringTransform(p, expr, 0, t.readOnlyBranches)) ||
		(t.readOnlyBranches && readOnlyCallPayload(p, expr)) {
		return true
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() || len(t.effects) >= 48 {
		return false
	}
	for _, arg := range call.Args {
		if !numericPure(p, arg) && !(t.stringTransforms && pathStringTransform(p, arg, 0, t.readOnlyBranches)) {
			return false
		}
	}
	method := sdkCallName(call, p.imports)
	keys := detectionKeys(method)
	if keys != 0 || method == "CallContract" {
		arity := keys
		switch method {
		case "CallContract":
			arity = 3
		case "PutState", "PutStateByte", "PutStateFromKey", "PutStateFromKeyByte":
			arity++
		}
		if len(call.Args) != arity {
			return false
		}
		location := make([]detectionValue, keys)
		for i := range location {
			location[i] = detectionString(call.Args[i], values)
			if t.readOnlyBranches && !location[i].known && location[i].object == nil {
				location[i] = explicitPathKey(call.Args[i])
			}
		}
		t.effects = append(t.effects, detectionEffect{method, owner, call, location, t.guarded, t.authorities})
		return true
	}
	if detectionIdentityScope(method) != "" || method == "GetArgs" || method == "GetSenderOrgId" {
		return len(call.Args) == 0
	}
	local, ok := p.guardDefinition(fn, call.Fun)
	if !ok || path.Dir(local.p.f.Path) != path.Dir(p.f.Path) {
		return false
	}
	args, ok := detectionArgs(local.fn, call, values)
	if !ok {
		return false
	}
	t.route = append(t.route, detectionEvidence(p, call))
	before := t.guarded
	beforeAuthority := t.authorities
	supported := t.body(local, args, guard, depth+1)
	t.guarded = before
	t.authorities = beforeAuthority
	return supported
}

// pathStringTransform recognizes ordinary text formatting with no callbacks.
// Bind the actual import and admit only simple operands or another such call.
// This classifies side effects; it does not equate the output to a ledger key.
func pathStringTransform(p parsed, expr ast.Expr, depth int, allowConversions bool) bool {
	if depth >= 8 {
		return false
	}
	call, ok := unparen217(expr).(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Obj != nil || p.imports[pkg.Name] != "strings" {
		return false
	}
	arity := 1
	switch sel.Sel.Name {
	case "TrimSpace", "ToLower", "ToUpper":
	case "TrimPrefix", "TrimSuffix":
		arity = 2
	default:
		return false
	}
	if len(call.Args) != arity {
		return false
	}
	for _, arg := range call.Args {
		switch x := unparen217(arg).(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return false
			}
		case *ast.Ident:
			if x.Obj == nil || (x.Obj.Kind != ast.Var && x.Obj.Kind != ast.Con) {
				return false
			}
		default:
			if allowConversions && numericPure(p, arg) && pureDetectionTree(arg) {
				continue
			}
			if !pathStringTransform(p, arg, depth+1, allowConversions) {
				return false
			}
		}
	}
	return true
}

func pureDetectionTree(expr ast.Expr) bool {
	pure := true
	ast.Inspect(expr, func(n ast.Node) bool {
		if !pure {
			return false
		}
		switch v := n.(type) {
		case *ast.FuncLit:
			pure = false
		case *ast.UnaryExpr:
			pure = v.Op != token.AND && v.Op != token.ARROW
		}
		return pure
	})
	return pure
}

func detectionOrder(effects []detectionEffect, profile reentrySourceProfile) (reentryOrder, bool) {
	var priorOnly reentryOrder
	for i, external := range effects {
		if external.method != "CallContract" {
			continue
		}
		for readIndex := i - 1; readIndex >= 0; readIndex-- {
			read := effects[readIndex]
			if !detectionRead(read.method) {
				continue
			}
			order := reentryOrder{read: read, external: external}
			for _, before := range effects[readIndex+1 : i] {
				if detectionWrite(before.method) && detectionSameKeys(read.keys, before.keys) {
					order.prior = append(order.prior, before)
				}
			}
			for _, after := range effects[i+1:] {
				if detectionWrite(after.method) && detectionSameKeys(read.keys, after.keys) {
					order.after = after
					return order, true
				}
			}
			if priorOnly.read.call == nil && order.semanticsPinned(profile) {
				priorOnly = order
			}
		}
	}
	return priorOnly, priorOnly.read.call != nil
}

func detectionEntryRoutes(files []parsed, policy Policy, ref SDKReference, profile reentrySourceProfile, bindings map[Evidence]LocalConstantBinding, senderAttributes, stringTransforms, readOnlyBranches bool, r *ScanResult) {
	forEachDetectionRoute(files, bindings, func(router ruleFunction, entry string, call *ast.CallExpr, proof LocalConstantBinding) {
		start := len(r.SecurityPaths)
		detectionRoute(router, entry, call, policy, ref, profile, senderAttributes, stringTransforms, readOnlyBranches, r)
		for i := start; proof.ID != "" && i < len(r.SecurityPaths); i++ {
			row := &r.SecurityPaths[i]
			row.EntryBindingID = proof.ID
			row.Route = append([]Evidence{proof.Use}, row.Route...)
		}
	})
}

func forEachDetectionRoute(files []parsed, bindings map[Evidence]LocalConstantBinding, visit func(ruleFunction, string, *ast.CallExpr, LocalConstantBinding)) {
	for _, p := range files {
		for _, decl := range p.tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "InvokeContract" || receiverType(fn) == "" || fn.Body == nil || len(fn.Body.List) != 1 {
				continue
			}
			unit := factUnit{p.f, p.tree, p.set, p.imports}
			if !responseType222(factFunction{&unit, fn}) || fn.Type.Params.NumFields() != 1 ||
				len(fn.Type.Params.List[0].Names) != 1 {
				continue
			}
			parameter, ok := fn.Type.Params.List[0].Type.(*ast.Ident)
			if !ok || parameter.Obj != nil || parameter.Name != "string" {
				continue
			}
			dispatch, ok := fn.Body.List[0].(*ast.SwitchStmt)
			if !ok || dispatch.Init != nil || !sameID211(dispatch.Tag, fn.Type.Params.List[0].Names[0]) {
				continue
			}
			for _, stmt := range dispatch.Body.List {
				match := stmt.(*ast.CaseClause)
				if len(match.List) != 1 || len(match.Body) != 1 {
					continue
				}
				entry := detectionString(match.List[0], nil)
				proof := bindings[detectionEvidence(p, match.List[0])]
				if !entry.known && proof.ID != "" {
					entry = detectionValue{value: proof.Value, known: true}
				}
				ret, ok := match.Body[0].(*ast.ReturnStmt)
				if !entry.known || !ok || len(ret.Results) != 1 {
					continue
				}
				call, ok := ret.Results[0].(*ast.CallExpr)
				if !ok {
					continue
				}
				visit(ruleFunction{p, fn}, entry.value, call, proof)
			}
		}
	}
}

func detectionRoute(router ruleFunction, entry string, call *ast.CallExpr, policy Policy, ref SDKReference, profile reentrySourceProfile, senderAttributes, stringTransforms, readOnlyBranches bool, r *ScanResult) {
	target, ok := router.p.guardDefinition(router.fn, call.Fun)
	if !ok {
		return
	}
	guard := policy.Protected[target.fn.Name.Name]
	if g := policy.Protected[entry]; g != "" {
		if guard != "" && guard != g {
			return
		}
		guard = g
	}
	if _, storeMap := parseStoreMapRole(guard); storeMap {
		guard = ""
	}
	trace := detectionTrace{stack: map[*ast.FuncDecl]bool{}, senderAttributes: senderAttributes,
		stringTransforms: stringTransforms, readOnlyBranches: readOnlyBranches}
	if !trace.expression(router, call, nil, guard, 0) {
		return
	}
	if guard != "" {
		for _, effect := range trace.effects {
			if !detectionWrite(effect.method) {
				continue
			}
			refs := authorityAtEffect(effect, ref)
			if effect.guarded && len(refs) > 0 {
				trace := SecurityPath{Category: "CM-G06", Entry: entry, Status: "AUTHORITY_BOUND_TO_WRITE",
					Route: trace.route, Effects: []Evidence{detectionEvidence(effect.owner.p, effect.call)}, Authorities: refs}
				if ref.Status == "DECLARED_VERSION_MATCH" && ref.Methods[effect.method] != "" {
					trace.SDKVersion, trace.SDKInterfaceSHA = ref.DeclaredVersion, ref.InterfaceSHA
				}
				r.SecurityPaths = append(r.SecurityPaths, trace)
			}
			if differing := disjointOwnerChecks(effect, ref); effect.guarded && len(differing) > 0 && len(refs) == 0 {
				addDetectionPath(r, entry, trace.route, effect, []detectionEffect{effect}, ref, "CM-G06", "DECLARED_OWNER_SCOPE_REVIEW",
					"声明鉴权与写入绑定到不同的对象标识",
					"已检查 SDK 调用者与链上所有者，但该读取和后续写入使用不同的固定对象标识。",
					"应核对业务策略是否要求按写入对象授权，以及该指定对象是否有独立管理规则。",
					"按业务规定核对鉴权读取与写入的对象标识，保留身份、权限读取和写入操作的失败处理。")
				r.SecurityPaths[len(r.SecurityPaths)-1].Authorities = differing
			}
			if !effect.guarded {
				addDetectionPath(r, entry, trace.route, effect, []detectionEffect{effect}, ref, "CM-G06", "DECLARED_GUARD_NOT_ENFORCED",
					"受保护入口未在状态写调用前执行声明的鉴权",
					"源码入口经过可追溯的本地委托到达状态写操作，之前没有能阻止写入的声明鉴权检查。",
					"业务策略将该入口列为受保护入口。此结论限定到源码和 SDK 调用顺序，链上权限配置需单独核对。",
					"在进入状态写操作前使用声明的鉴权函数验证真实调用者，鉴权失败时返回；保留原业务流程和状态写入错误处理。")
				break
			}
		}
	}
	if order, ok := detectionOrder(trace.effects, profile); ok && ref.Status == "DECLARED_VERSION_MATCH" {
		addReentryPath(r, entry, trace.route, order, ref, profile)
	}
}

func addReentryPath(r *ScanResult, entry string, route []Evidence, order reentryOrder, ref SDKReference, profile reentrySourceProfile) {
	effects := order.effects()
	for _, item := range effects {
		if ref.Methods[item.method] == "" {
			return
		}
	}
	title := "跨合约调用前后涉及同一状态位置"
	reason := "该入口的可追溯源码分支先读取状态，之后委托其他合约，最后请求写入同一状态位置。"
	condition := "需要核对实际 VM、被调用合约及已生效的防护，确认中间状态是否对再次进入同一业务路径可见。"
	advice := "让同一状态的更新与对外调用保持一致的安全顺序，保留原业务语义，并核对状态操作与跨合约响应的错误处理。"
	var state *ReentryStateObservation
	if len(order.prior) != 0 {
		state = &ReentryStateObservation{PreCallWrites: len(order.prior), PostCallWrite: order.after.call != nil, Visibility: reentryVisibilityUnverified}
		title = "跨合约调用前的同键写入可见性待核对"
		reason = "源码先读取并写入同一状态位置，再调用其他合约。仍需核对嵌套路径能看到的状态。"
		if state.PostCallWrite {
			reason += "调用返回后的可追溯分支还会请求写入该位置。"
		}
		if order.semanticsPinned(profile) {
			state.Visibility, state.SDKModuleSum, state.RuntimeProfileSHA = profile.visibility, profile.moduleSum, profile.sourceSHA
			reason += "已校验的 SDK 先缓存这些普通写入，跨合约请求未携带该缓存。"
		}
		advice = "核对实际运行时的状态可见性与应用的重入保护。修复时保留原有业务校验、状态写入与跨合约响应的错误处理。"
	}
	addDetectionPath(r, entry, route, order.external, effects, ref, "CM-G07", "RUNTIME_REACHABILITY_UNRESOLVED", title, reason, condition, advice)
	r.SecurityPaths[len(r.SecurityPaths)-1].ReentryState = state
}

func pathsForFinding(paths []SecurityPath, finding Finding) []SecurityPath {
	var out []SecurityPath
	for _, row := range paths {
		if row.FindingID == finding.ID {
			out = append(out, row)
		} else if row.Status == "AUTHORITY_BOUND_TO_WRITE" && len(row.Effects) == 1 &&
			(FindingID(Finding{Category: row.Category, Evidence: row.Effects[0]}) == finding.ID || senderAttributeWriteInFinding(row, finding)) {
			out = append(out, row)
		}
	}
	return out
}

func senderAttributeWriteInFinding(row SecurityPath, finding Finding) bool {
	at, write := finding.Evidence, row.Effects[0]
	if finding.Category != "CM-G06" || row.Category != "CM-G06" || at.File != write.File ||
		at.StartLine != at.EndLine || at.Start > write.Start || at.End < write.End {
		return false
	}
	for _, authority := range row.Authorities {
		if authority.Kind == senderAttributeMatch {
			return true
		}
	}
	return false
}

func addDetectionPath(r *ScanResult, entry string, route []Evidence,
	effect detectionEffect, sequence []detectionEffect, ref SDKReference, category, status, title, reason, condition, suggestion string) {
	owner := effect.owner
	evidence := detectionEvidence(owner.p, effect.call)
	proposed := Finding{Category: category, Evidence: evidence}
	id := FindingID(proposed)
	owner.p.add(r, owner.fn, effect.call, category, title, "Medium", "HEURISTIC", "entry-bound SDK source path",
		reason, condition, suggestion)
	trace := SecurityPath{FindingID: id, Category: category, Entry: entry, Status: status,
		Route: route}
	if ref.Status == "DECLARED_VERSION_MATCH" && ref.Methods[effect.method] != "" {
		trace.SDKVersion, trace.SDKInterfaceSHA = ref.DeclaredVersion, ref.InterfaceSHA
	}
	for _, item := range sequence {
		trace.Effects = append(trace.Effects, detectionEvidence(item.owner.p, item.call))
	}
	r.SecurityPaths = append(r.SecurityPaths, trace)
}
