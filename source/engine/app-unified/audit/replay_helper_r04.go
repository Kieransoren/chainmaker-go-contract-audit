package audit

import (
	"go/ast"
	"go/token"
	"strings"
)

const replayHelperPolicyR04 = "source-replay-helper-return/1.0"
const replayHelperScopeR04 = "Bounded supplied-source shape: two independent GetArgs string values, one checked marker read, a pure two-string/(string,error) helper with an explicit previous-marker duplicate guard, then distinct-namespace business/marker writes with immediate SDK error rejection and a payload Success. Normal calls/returns and the stated SDK outcomes are assumptions. Marker rejection follows the read and precedes protected writes. No target execution, external reachability, deployed SDK/credentials, commit/rollback, concurrency/replay safety or tested-patch approval; unknown syntax remains unsupported."

type ReplayHelperWitnessR04 struct {
	ID              string            `json:"proof_id"`
	Actor           string            `json:"actor"`
	Policy          string            `json:"policy"`
	SourceDigest    string            `json:"source_digest"`
	PolicyDigest    string            `json:"replay_policy_digest"`
	SDKInterfaceSHA string            `json:"sdk_reference_sha256"`
	Function        string            `json:"function"`
	Helper          string            `json:"helper"`
	IdentifierKey   string            `json:"identifier_argument_key"`
	IdentifierLocal string            `json:"identifier_local"`
	PayloadKey      string            `json:"payload_argument_key"`
	PayloadLocal    string            `json:"payload_local"`
	MarkerKind      string            `json:"marker_return_kind"`
	MarkerConstant  string            `json:"marker_constant,omitempty"`
	AdmittedInputs  map[string]string `json:"conditional_inputs"`
	Assumptions     []string          `json:"conditional_source_assumptions"`
	Evidence        []Evidence        `json:"source_evidence"`
	Scope           string            `json:"scope"`
}

type replayHelperAnalysisR04 struct {
	witness                 ReplayHelperWitnessR04
	root, helper            factFunction
	identifier, payload     *ast.Ident
	args, read, markerWrite *ast.CallExpr
	lookup                  *ast.AssignStmt
}

func replayCallR04(expr ast.Expr, n int) (*ast.CallExpr, bool) {
	c, ok := expr.(*ast.CallExpr)
	return c, ok && !c.Ellipsis.IsValid() && len(c.Args) == n
}
func replaySDKFunctionR04(c *ast.CallExpr, u *factUnit, name string) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && u.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
}
func replayErrorGuardR04(g *ast.IfStmt, u *factUnit, err *ast.Ident) bool {
	if g == nil || g.Else != nil || err == nil || err.Obj == nil || len(g.Body.List) != 1 {
		return false
	}
	cond, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !sameID211(cond.X, err) || !namedBuiltinR03(cond.Y, "nil") {
		return false
	}
	ret, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	c, ok := replayCallR04(ret.Results[0], 1)
	if !ok || !replaySDKFunctionR04(c, u, "Error") {
		return false
	}
	message, ok := replayCallR04(c.Args[0], 0)
	if !ok {
		return false
	}
	sel, ok := message.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Error" && sameID211(sel.X, err)
}
func replayStringLookupR04(expr ast.Expr, args *ast.Ident) (string, bool) {
	c, ok := replayCallR04(expr, 1)
	if !ok || !namedBuiltinR03(c.Fun, "string") {
		return "", false
	}
	x, ok := c.Args[0].(*ast.IndexExpr)
	if !ok || !sameID211(x.X, args) {
		return "", false
	}
	return literalString(x.Index)
}
func replayAssignedCallR04(stmt ast.Stmt, names int) (*ast.AssignStmt, *ast.CallExpr, bool) {
	a, ok := stmt.(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != names || len(a.Rhs) != 1 {
		return nil, nil, false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	return a, c, ok && !c.Ellipsis.IsValid()
}
func replayAssignedIDR04(a *ast.AssignStmt, i int) (*ast.Ident, bool) {
	id, ok := a.Lhs[i].(*ast.Ident)
	return id, ok && id.Name != "_" && id.Obj != nil
}
func replayCheckedWriteR04(stmt ast.Stmt, u *factUnit, key, value *ast.Ident) (*ast.CallExpr, string, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init == nil {
		return nil, "", false
	}
	a, c, ok := replayAssignedCallR04(g.Init, 1)
	if !ok || sdkCallName(c, u.imports) != "PutState" || len(c.Args) != 3 {
		return nil, "", false
	}
	err, ok := replayAssignedIDR04(a, 0)
	ns, literal := literalString(c.Args[0])
	return c, ns, ok && literal && ns != "" && sameID211(c.Args[1], key) && sameID211(c.Args[2], value) && replayErrorGuardR04(g, u, err)
}

func analyzeReplayHelperR04(s Snapshot, function string, requirement ReplayRequirement) *replayHelperAnalysisR04 {
	if !s.replayHelpersR04 || !s.replayCoverage226 || !s.sdkPaths222 || !sourceFixPins217(s) || !sourcePolicyPins241(s) ||
		Hash(JSON(s.Manifest)) != s.Digest || s.Policy.Replays[function] != requirement {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" || !strings.Contains(strings.ReplaceAll(ref.Methods["GetArgs"], " ", ""), "map[string][]byte") || ref.Methods["GetState"] == "" || ref.Methods["PutState"] == "" {
		return nil
	}
	x := indexFlows211(s)
	if x == nil || x.names["error"] != 0 || len(x.functions[function]) != 1 {
		return nil
	}
	root := x.functions[function][0]
	f, u := root.decl, root.unit
	if f.Recv != nil || f.Type.TypeParams != nil || f.Type.Params == nil || len(f.Type.Params.List) != 0 || f.Body == nil || len(f.Body.List) != 9 || !replayEntryFound(x.units, f) {
		return nil
	}
	if f.Type.Results == nil || len(f.Type.Results.List) != 1 || len(f.Type.Results.List[0].Names) != 0 {
		return nil
	}
	response, responseOK := f.Type.Results.List[0].Type.(*ast.SelectorExpr)
	if !responseOK || response.Sel.Name != "Response" {
		return nil
	}
	responsePackage, responseOK := response.X.(*ast.Ident)
	if !responseOK || responsePackage.Obj != nil || u.imports[responsePackage.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo" {
		return nil
	}
	a0, get, ok := replayAssignedCallR04(f.Body.List[0], 1)
	if !ok || len(get.Args) != 0 || sdkCallName(get, u.imports) != "GetArgs" {
		return nil
	}
	args, ok := replayAssignedIDR04(a0, 0)
	if !ok {
		return nil
	}
	lookup, ok := f.Body.List[1].(*ast.AssignStmt)
	if !ok || lookup.Tok != token.DEFINE || len(lookup.Lhs) != 2 || len(lookup.Rhs) != 2 {
		return nil
	}
	id, idOK := replayAssignedIDR04(lookup, 0)
	body, bodyOK := replayAssignedIDR04(lookup, 1)
	idKey, keyOK := replayStringLookupR04(lookup.Rhs[0], args)
	bodyKey, payloadOK := replayStringLookupR04(lookup.Rhs[1], args)
	if !idOK || !bodyOK || !keyOK || !payloadOK || idKey != requirement.Identifier || bodyKey == idKey || id.Obj == body.Obj {
		return nil
	}
	a2, read, ok := replayAssignedCallR04(f.Body.List[2], 2)
	if !ok || sdkCallName(read, u.imports) != "GetState" || len(read.Args) != 2 {
		return nil
	}
	ns, literal := literalString(read.Args[0])
	previous, pOK := replayAssignedIDR04(a2, 0)
	readErr, eOK := replayAssignedIDR04(a2, 1)
	g3, guardOK := f.Body.List[3].(*ast.IfStmt)
	if !literal || ns != requirement.Namespace || !sameID211(read.Args[1], id) || !pOK || !eOK || !guardOK || g3.Init != nil || !replayErrorGuardR04(g3, u, readErr) {
		return nil
	}
	a4, invoke, ok := replayAssignedCallR04(f.Body.List[4], 2)
	if !ok || len(invoke.Args) != 2 || !sameID211(invoke.Args[0], id) || !sameID211(invoke.Args[1], previous) {
		return nil
	}
	callee, ok := invoke.Fun.(*ast.Ident)
	if !ok || callee.Obj != nil && callee.Obj.Kind != ast.Fun || len(x.functions[callee.Name]) != 1 {
		return nil
	}
	helper := x.functions[callee.Name][0]
	if helper.decl.Recv != nil || helper.decl.Type.TypeParams != nil || helper.decl.Body == nil || len(helper.decl.Body.List) != 2 || helper.unit.file.Path == "" {
		return nil
	}
	// Functions in a different directory cannot be linked by a bare source name.
	if sourceDirectoryR04(helper.unit.file.Path) != sourceDirectoryR04(u.file.Path) {
		return nil
	}
	params, order, valid := stringParams227(helper)
	results := helper.decl.Type.Results
	if !valid || len(order) != 2 || results == nil || len(results.List) != 2 || len(results.List[0].Names) != 0 || len(results.List[1].Names) != 0 || !namedBuiltinR03(results.List[0].Type, "string") || !namedBuiltinR03(results.List[1].Type, "error") {
		return nil
	}
	hGuard, ok := helper.decl.Body.List[0].(*ast.IfStmt)
	if !ok || hGuard.Init != nil || hGuard.Else != nil || len(hGuard.Body.List) != 1 {
		return nil
	}
	cond, ok := hGuard.Cond.(*ast.BinaryExpr)
	empty, emptyOK := "", false
	if ok {
		empty, emptyOK = literalString(cond.Y)
	}
	if !ok || cond.Op != token.NEQ || !sameID211(cond.X, params[order[1]]) || !emptyOK || empty != "" {
		return nil
	}
	dup, ok := hGuard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(dup.Results) != 2 {
		return nil
	}
	zero, zOK := literalString(dup.Results[0])
	newError, errorOK := replayCallR04(dup.Results[1], 1)
	if !zOK || zero != "" || !errorOK || !packageCall211(newError, helper.unit, "errors", "New") {
		return nil
	}
	if _, ok := literalString(newError.Args[0]); !ok {
		return nil
	}
	last, ok := helper.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(last.Results) != 2 || !namedBuiltinR03(last.Results[1], "nil") {
		return nil
	}
	kind, constant := "identifier", ""
	if !sameID211(last.Results[0], params[order[0]]) {
		constant, ok = literalString(last.Results[0])
		if !ok {
			return nil
		}
		kind = "constant"
	}
	marker, mOK := replayAssignedIDR04(a4, 0)
	helperErr, heOK := replayAssignedIDR04(a4, 1)
	g5, gOK := f.Body.List[5].(*ast.IfStmt)
	if !mOK || !heOK || !gOK || g5.Init != nil || !replayErrorGuardR04(g5, u, helperErr) {
		return nil
	}
	businessWrite, businessNS, bwOK := replayCheckedWriteR04(f.Body.List[6], u, id, body)
	markerWrite, markerNS, mwOK := replayCheckedWriteR04(f.Body.List[7], u, id, marker)
	if !bwOK || !mwOK || markerNS != requirement.Namespace || businessNS == markerNS {
		return nil
	}
	ret, ok := f.Body.List[8].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	success, ok := replayCallR04(ret.Results[0], 1)
	if !ok || !replaySDKFunctionR04(success, u, "Success") {
		return nil
	}
	bytes, ok := replayCallR04(success.Args[0], 1)
	if !ok || !sameID211(bytes.Args[0], body) {
		return nil
	}
	array, ok := bytes.Fun.(*ast.ArrayType)
	if !ok || array.Len != nil || !namedBuiltinR03(array.Elt, "byte") {
		return nil
	}
	a := &replayHelperAnalysisR04{root: root, helper: helper, identifier: id, payload: body, args: get, read: read, markerWrite: markerWrite, lookup: lookup}
	w := ReplayHelperWitnessR04{Actor: "HOST_REPLAY_HELPER_VERIFIER", Policy: replayHelperPolicyR04, SourceDigest: s.Digest,
		PolicyDigest: Hash(JSON(s.Policy.Replays)), SDKInterfaceSHA: ref.InterfaceSHA, Function: function, Helper: callee.Name,
		IdentifierKey: idKey, IdentifierLocal: id.Name, PayloadKey: bodyKey, PayloadLocal: body.Name,
		MarkerKind: kind, MarkerConstant: constant, AdmittedInputs: map[string]string{id.Name: "", body.Name: "payload"},
		Assumptions: []string{"All shown calls and evaluations return normally; GetArgs and string conversions use the pinned reference signature.", "For the shown admitted Success path the marker read returns an empty value and nil error.", "Both shown PutState calls return nil errors before the source Success return; this is not observed persistence or commit."},
		Evidence: []Evidence{u.evidence(f), u.evidence(get), u.evidence(lookup), u.evidence(read), u.evidence(g3),
			u.evidence(invoke), helper.unit.evidence(helper.decl), u.evidence(g5), u.evidence(businessWrite), u.evidence(markerWrite), u.evidence(success)}, Scope: replayHelperScopeR04}
	for _, e := range w.Evidence {
		if ValidateEvidence(s, e) != nil {
			return nil
		}
	}
	w.ID = "rh_" + Hash(JSON(w))[:32]
	a.witness = w
	return a
}

func sourceDirectoryR04(path string) string {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return ""
	}
	return path[:i]
}

func replayHelperCheckR04(s Snapshot, c BusinessCheck) (*BusinessCheck, bool) {
	a := analyzeReplayHelperR04(s, c.Function, c.Requirement)
	if a == nil {
		return nil, false
	}
	c.ToolVersion = ReplayCoverageVersion226
	c.ID = "b_" + Hash([]byte(c.ToolVersion + "/" + s.Digest + "/replay/" + c.Function))[:32]
	c.HelperR04 = &a.witness
	c.Scope = replayHelperScopeR04
	c.Checks = []string{}
	c.Observations = append([]Evidence{}, a.witness.Evidence...)
	e := a.root.unit.evidence(a.root.decl)
	c.Evidence = &e
	c.SourceStatus = "GUARD_AND_MARKER_PRESENT"
	if a.witness.MarkerKind == "identifier" || a.witness.MarkerConstant == "" {
		c.SourceStatus = "DECLARED_GUARD_MISSING"
		code, fact := "EMPTY_MARKER_WRITE", "辅助函数在无重复时返回空常量，标记写入未满足显式策略的非空标记条件；仅为SDK正常返回及nil错误假设下的源码路径。"
		if a.witness.MarkerKind == "identifier" {
			code, fact = emptyMarkerInputCause226, "GetArgs 的标识字符串允许为空；旧标记为空且相关SDK错误为nil时，纯辅助函数返回该空标识，随后拟写空标记并到达Success。只建立一个有界条件反例，不证明实际SDK状态、链上重复成功或提交/回滚。"
			c.MarkerInputPath226 = replayHelperMarkerPathR04(a)
		}
		write := a.root.unit.evidence(a.markerWrite)
		c.Causes = []ReplayCause{replayCause(s, c, code, fact, "WRITE_NONEMPTY_MARKER", &write)}
		c.Checks = []string{"NONEMPTY_MARKER_REQUIREMENT_NOT_ESTABLISHED_AT_PROTECTED_WRITE"}
	}
	c.MarkerInputDomain222 = replayHelperDomainR04(a, c)
	c.Origin237 = replayOrigin237(s, c)
	return &c, true
}

func replayHelperMarkerPathR04(a *replayHelperAnalysisR04) *MarkerInputPath226 {
	return &MarkerInputPath226{Policy: replayHelperPolicyR04, SourceDigest: a.witness.SourceDigest, Function: a.root.unit.evidence(a.root.decl),
		MarkerWrite: a.root.unit.evidence(a.markerWrite), ValueParameter: a.identifier.Name, Status: markerEmptyStatus226,
		AdmittedInputs: map[string]string{a.identifier.Name: "", a.payload.Name: "payload"}, Scope: replayHelperScopeR04}
}
func replayHelperDomainR04(a *replayHelperAnalysisR04, c BusinessCheck) *MarkerInputDomain222 {
	return &MarkerInputDomain222{Policy: markerAdvicePolicy226(c), SourceDigest: a.witness.SourceDigest, Function: a.root.unit.evidence(a.root.decl),
		MarkerWrite: a.root.unit.evidence(a.markerWrite), Status: "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL",
		AdmittedInputs: map[string]string{a.identifier.Name: "", a.payload.Name: "payload"}, Scope: replayHelperScopeR04}
}
func replayHelperBoundR04(s Snapshot, c BusinessCheck) *replayHelperAnalysisR04 {
	if c.HelperR04 == nil || c.ToolVersion != ReplayCoverageVersion226 || !boundReplayCheckVersion226(s, c) {
		return nil
	}
	a := analyzeReplayHelperR04(s, c.Function, c.Requirement)
	if a == nil || string(JSON(c.HelperR04)) != string(JSON(a.witness)) {
		return nil
	}
	return a
}
func replayIdentifierNameR04(c BusinessCheck) string {
	if c.ReceiverR02 != nil {
		return c.ReceiverR02.IdentifierLocal
	}
	if c.HelperR04 != nil {
		return c.HelperR04.IdentifierLocal
	}
	return c.Requirement.Identifier
}

func replayHelperFunctionR04(s Snapshot, f factFunction) *replayHelperAnalysisR04 {
	a := analyzeReplayHelperR04(s, f.decl.Name.Name, s.Policy.Replays[f.decl.Name.Name])
	if a == nil || string(JSON(f.unit.evidence(f.decl))) != string(JSON(a.root.unit.evidence(a.root.decl))) {
		return nil
	}
	return a
}
func replayHelperMarkerSourceR04(s Snapshot, c BusinessCheck, f factFunction) (*ast.CallExpr, map[string]*ast.Ident, bool) {
	a := replayHelperBoundR04(s, c)
	if a == nil || string(JSON(f.unit.evidence(f.decl))) != string(JSON(a.root.unit.evidence(a.root.decl))) {
		return nil, nil, false
	}
	return a.markerWrite, map[string]*ast.Ident{a.identifier.Name: a.identifier, a.payload.Name: a.payload}, true
}
func replayHelperCheckCanonicalR04(s Snapshot, c BusinessCheck) bool {
	if c.HelperR04 == nil {
		return true
	}
	base := BusinessCheck{Kind: "BIZ-R01", Function: c.Function, Requirement: c.Requirement, Status: "SOURCE_ONLY"}
	actual, ok := replayHelperCheckR04(s, base)
	if !ok {
		return false
	}
	return c.ID == actual.ID && c.ToolVersion == actual.ToolVersion && c.Kind == actual.Kind && c.SourceStatus == actual.SourceStatus &&
		c.Scope == actual.Scope && string(JSON(c.Evidence)) == string(JSON(actual.Evidence)) &&
		string(JSON(c.Observations)) == string(JSON(actual.Observations)) && string(JSON(c.Causes)) == string(JSON(actual.Causes)) &&
		string(JSON(c.HelperR04)) == string(JSON(actual.HelperR04)) && string(JSON(c.MarkerInputPath226)) == string(JSON(actual.MarkerInputPath226)) &&
		string(JSON(c.MarkerInputDomain222)) == string(JSON(actual.MarkerInputDomain222)) && string(JSON(c.Origin237)) == string(JSON(actual.Origin237))
}
func replayHelperInputParametersR04(s Snapshot, f factFunction) (map[string]*ast.Ident, bool) {
	a := replayHelperFunctionR04(s, f)
	if a == nil {
		return nil, false
	}
	return map[string]*ast.Ident{a.identifier.Name: a.identifier, a.payload.Name: a.payload}, true
}

const replayHelperReviewObligationR04 = "source_helper_return_r04 is a HOST source proof, not model output or execution. It binds GetArgs local strings through one pure duplicate-guard helper to the actual marker write. A marker_return_kind of identifier may return empty for the exact conditional_inputs; a nonempty constant remains nonempty. Marker reads precede helper duplicate rejection, which precedes BOTH protected writes. Keep all nil SDK-error and normal-return assumptions; never infer ledger application/commit or guaranteed repeated exploitation. For repair replace the ORIGINAL marker value with a nonempty constant, preserve empty identifiers, payload return and all SDK error checks. Copy the current check/cause/action IDs, not IDs from older tool context. A correct binding does not approve all prose or a patch."

func replayHelperObligationR04(checks []BusinessCheck) string {
	for _, c := range checks {
		if c.HelperR04 != nil {
			return replayHelperReviewObligationR04
		}
	}
	return ""
}
