package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const helperContextPolicyR06 = "source-helper-publisher-context/1.0"
const helperContextObligationR06 = "HOST helper contexts bind only the closed source shapes shown. Environment: compare TrimSpace(raw) with the fallback prefix, not mere presence/nonemptiness or raw-string inequality; two raw environments can have the same output. The SAME invocation supplies one value to PutState and Success; distinguish cross-run/node differences and attempted writes from observed persistence. Identity: preserve the FULL agreeing policy/source literals, evaluate all/any with four equality classes, retain identity-read and publish PutState error rejection before Success. Error==nil and normal completion are conditional prerequisites, never observed SDK/ledger outcomes. Do not infer credentials, reachability, commit/rollback or tested patches. Correct failed text fields/basis; source evidence is not semantic approval."

type PublisherContextR06 struct {
	Function    string   `json:"function"`
	Namespace   string   `json:"namespace"`
	Field       string   `json:"field"`
	Declaration Evidence `json:"source_declaration"`
	Write       Evidence `json:"source_write"`
	ErrorGuard  Evidence `json:"source_error_rejection"`
	Success     Evidence `json:"source_success_return"`
	SameValue   bool     `json:"same_source_value_for_write_and_success"`
	SDKAliases  []string `json:"source_sdk_aliases"`
}
type EnvironmentCaseR06 struct {
	Present bool   `json:"present"`
	Raw     string `json:"raw_value"`
	Trimmed string `json:"trimmed_value"`
	Body    string `json:"fixed_body"`
	Output  string `json:"conditional_payload"`
	Differs bool   `json:"differs_from_fallback_payload"`
}
type EnvironmentContextR06 struct {
	Key        string               `json:"environment_key"`
	BodyKey    string               `json:"body_argument_key"`
	Fallback   string               `json:"fallback_prefix"`
	Separator  string               `json:"separator"`
	ValueLocal string               `json:"helper_environment_local"`
	Normalizer string               `json:"source_normalizer_expression"`
	Cases      []EnvironmentCaseR06 `json:"finite_source_cases"`
	Condition  string               `json:"effective_difference_condition"`
}
type IdentityTermR06 struct {
	Variable    string   `json:"helper_parameter"`
	CallerLocal string   `json:"guard_local"`
	Method      string   `json:"sdk_method"`
	Reference   string   `json:"full_source_and_policy_reference"`
	Read        Evidence `json:"sdk_read"`
	Comparison  Evidence `json:"helper_comparison"`
}
type IdentityCaseR06 struct {
	PK           bool `json:"public_key_matches"`
	Org          bool `json:"organization_matches"`
	SourceAllows bool `json:"source_helper_allows"`
	PolicyAllows bool `json:"declared_policy_allows"`
}
type IdentityContextR06 struct {
	Guard       string            `json:"guard"`
	PolicyMatch string            `json:"declared_match"`
	Operator    string            `json:"source_matching_operator"`
	Terms       []IdentityTermR06 `json:"terms"`
	Cases       []IdentityCaseR06 `json:"four_equality_classes"`
}
type HelperContextR06 struct {
	ID              string                 `json:"binding_id"`
	Actor           string                 `json:"actor"`
	Policy          string                 `json:"policy"`
	SourceDigest    string                 `json:"source_digest"`
	PolicyDigest    string                 `json:"business_policy_digest"`
	SDKInterfaceSHA string                 `json:"sdk_reference_sha256"`
	Kind            string                 `json:"kind"`
	Root            string                 `json:"source_root_function"`
	Helper          string                 `json:"helper"`
	HelperEvidence  Evidence               `json:"helper_evidence"`
	RootEvidence    Evidence               `json:"root_evidence"`
	Evidence        []Evidence             `json:"source_evidence"`
	Publisher       PublisherContextR06    `json:"publisher"`
	Environment     *EnvironmentContextR06 `json:"environment,omitempty"`
	Identity        *IdentityContextR06    `json:"identity,omitempty"`
	Assumptions     []string               `json:"conditional_assumptions"`
	Scope           string                 `json:"scope"`
}
type helperContextIndexR06 struct {
	digest, policy, sdk string
	contexts            []HelperContextR06
}
type publisherAnalysisR06 struct {
	context PublisherContextR06
	fn      factFunction
}

func responseResultR06(fn factFunction) bool {
	r := fn.decl.Type.Results
	if r == nil || len(r.List) != 1 || len(r.List[0].Names) != 0 {
		return false
	}
	sel, ok := r.List[0].Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Response" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && fn.unit.imports[id.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
}
func uniqueFunctionR06(x *flowIndex211, name string) (factFunction, bool) {
	fs := x.functions[name]
	if len(fs) != 1 || fs[0].decl.Recv != nil || fs[0].decl.Type.TypeParams != nil || fs[0].decl.Body == nil {
		return factFunction{}, false
	}
	return fs[0], true
}
func bareCallNameR06(c *ast.CallExpr) (string, bool) {
	id, ok := c.Fun.(*ast.Ident)
	return func() string {
		if !ok {
			return ""
		}
		return id.Name
	}(), ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) && !c.Ellipsis.IsValid()
}
func publisherR06(s Snapshot, x *flowIndex211, name string) *publisherAnalysisR06 {
	fn, ok := uniqueFunctionR06(x, name)
	if !ok || !responseResultR06(fn) || len(fn.decl.Body.List) != 2 {
		return nil
	}
	params, order, ok := stringParams227(fn)
	if !ok || len(order) != 1 {
		return nil
	}
	value := params[order[0]]
	g, ok := fn.decl.Body.List[0].(*ast.IfStmt)
	if !ok || g.Init == nil {
		return nil
	}
	a, call, ok := replayAssignedCallR04(g.Init, 1)
	if !ok || sdkCallName(call, fn.unit.imports) != "PutState" || len(call.Args) != 3 || !sameID211(call.Args[2], value) {
		return nil
	}
	err, ok := replayAssignedIDR04(a, 0)
	ns, nok := literalString(call.Args[0])
	field, fok := literalString(call.Args[1])
	if !ok || !nok || !fok || !replayErrorGuardR04(g, fn.unit, err) {
		return nil
	}
	r, ok := fn.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil
	}
	success, ok := replayCallR04(r.Results[0], 1)
	if !ok || !replaySDKFunctionR04(success, fn.unit, "Success") {
		return nil
	}
	bytes, ok := replayCallR04(success.Args[0], 1)
	if !ok || !sameID211(bytes.Args[0], value) {
		return nil
	}
	array, ok := bytes.Fun.(*ast.ArrayType)
	if !ok || array.Len != nil || !namedBuiltinR03(array.Elt, "byte") {
		return nil
	}
	aliases := []string{}
	for a, p := range fn.unit.imports {
		if p == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			aliases = append(aliases, a)
		}
	}
	sort.Strings(aliases)
	return &publisherAnalysisR06{fn: fn, context: PublisherContextR06{Function: name, Namespace: ns, Field: field, Declaration: fn.unit.evidence(fn.decl), Write: fn.unit.evidence(call), ErrorGuard: fn.unit.evidence(g), Success: fn.unit.evidence(success), SameValue: true, SDKAliases: aliases}}
}
func argumentStringR06(e ast.Expr, u *factUnit) (string, bool) {
	c, ok := replayCallR04(e, 1)
	if !ok || !namedBuiltinR03(c.Fun, "string") {
		return "", false
	}
	ix, ok := c.Args[0].(*ast.IndexExpr)
	if !ok {
		return "", false
	}
	get, ok := replayCallR04(ix.X, 0)
	if !ok || sdkCallName(get, u.imports) != "GetArgs" {
		return "", false
	}
	key, ok := literalString(ix.Index)
	return key, ok && key != ""
}
func trimCallR06(e ast.Expr, u *factUnit, v *ast.Ident) bool {
	c, ok := replayCallR04(e, 1)
	return ok && packageCall211(c, u, "strings", "TrimSpace") && sameID211(c.Args[0], v)
}
func plusPayloadR06(e ast.Expr, body *ast.Ident) (ast.Expr, string, bool) {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || b.Op != token.ADD || !sameID211(b.Y, body) {
		return nil, "", false
	}
	left, ok := b.X.(*ast.BinaryExpr)
	if !ok || left.Op != token.ADD {
		return nil, "", false
	}
	sep, ok := literalString(left.Y)
	return left.X, sep, ok && sep != "" && len(sep) <= 8
}
func newContextR06(s Snapshot, root, helper factFunction, pub *publisherAnalysisR06, kind string) *HelperContextR06 {
	if sourceDirectoryR04(root.unit.file.Path) != sourceDirectoryR04(helper.unit.file.Path) || sourceDirectoryR04(root.unit.file.Path) != sourceDirectoryR04(pub.fn.unit.file.Path) {
		return nil
	}
	return &HelperContextR06{Actor: "HOST_BOUNDED_HELPER_CONTEXT_VERIFIER", Policy: helperContextPolicyR06, SourceDigest: s.Digest, PolicyDigest: Hash(JSON(s.Policy)), SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Kind: kind, Root: root.decl.Name.Name, Helper: helper.decl.Name.Name, HelperEvidence: helper.unit.evidence(helper.decl), RootEvidence: root.unit.evidence(root.decl), Publisher: pub.context,
		Assumptions: []string{"All shown calls and ordinary evaluations complete normally; GetArgs uses the pinned map[string][]byte reference.", "Successful source return additionally requires the publisher PutState error to be nil; this is not an observed SDK outcome or persistence/commit."},
		Scope:       "Closed supplied-source helper/root/publisher shapes and finite countermodels only. Caller syntax does not prove external reachability, identity authenticity, normal completion, actual environment, SDK application, ledger commit/rollback or a tested patch. Advice and whole-report semantics need separate review; unknown shapes receive no bridge."}
}
func environmentContextR06(s Snapshot, x *flowIndex211, root factFunction) *HelperContextR06 {
	if !responseResultR06(root) || root.decl.Type.Params.NumFields() != 0 || len(root.decl.Body.List) != 1 || !replayEntryFound(x.units, root.decl) {
		return nil
	}
	r, ok := root.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil
	}
	pc, ok := replayCallR04(r.Results[0], 1)
	if !ok {
		return nil
	}
	pn, ok := bareCallNameR06(pc)
	if !ok {
		return nil
	}
	pub := publisherR06(s, x, pn)
	if pub == nil {
		return nil
	}
	hc, ok := replayCallR04(pc.Args[0], 2)
	if !ok {
		return nil
	}
	hn, ok := bareCallNameR06(hc)
	if !ok {
		return nil
	}
	helper, ok := uniqueFunctionR06(x, hn)
	if !ok || !stringResult211(helper.decl) || helper.decl.Type.Params.NumFields() != 2 || len(helper.decl.Body.List) != 3 {
		return nil
	}
	fields := helper.decl.Type.Params.List
	if len(fields) != 2 || len(fields[0].Names) != 1 || len(fields[1].Names) != 1 || !namedBuiltinR03(fields[0].Type, "string") {
		return nil
	}
	body := fields[0].Names[0]
	lookup := fields[1].Names[0]
	ft, ok := fields[1].Type.(*ast.FuncType)
	if !ok || ft.Params.NumFields() != 0 || ft.Results == nil || len(ft.Results.List) != 2 || !namedBuiltinR03(ft.Results.List[0].Type, "string") || !namedBuiltinR03(ft.Results.List[1].Type, "bool") {
		return nil
	}
	key, ok := argumentStringR06(hc.Args[0], root.unit)
	if !ok {
		return nil
	}
	closure, ok := hc.Args[1].(*ast.FuncLit)
	if !ok || closure.Type.Params.NumFields() != 0 || closure.Type.Results == nil || len(closure.Type.Results.List) != 2 || !namedBuiltinR03(closure.Type.Results.List[0].Type, "string") || !namedBuiltinR03(closure.Type.Results.List[1].Type, "bool") || len(closure.Body.List) != 1 {
		return nil
	}
	cr, ok := closure.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(cr.Results) != 1 {
		return nil
	}
	read, ok := replayCallR04(cr.Results[0], 1)
	if !ok || !packageCall211(read, root.unit, "os", "LookupEnv") {
		return nil
	}
	envKey, ok := literalString(read.Args[0])
	if !ok || envKey == "" || len(envKey) > 128 {
		return nil
	}
	a, lc, ok := replayAssignedCallR04(helper.decl.Body.List[0], 2)
	if !ok || len(lc.Args) != 0 || !sameID211(lc.Fun, lookup) {
		return nil
	}
	v, vok := replayAssignedIDR04(a, 0)
	present, pok := replayAssignedIDR04(a, 1)
	if !vok || !pok || v.Obj == present.Obj {
		return nil
	}
	g, ok := helper.decl.Body.List[1].(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return nil
	}
	cond, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.LAND || !sameID211(cond.X, present) {
		return nil
	}
	cmp, ok := cond.Y.(*ast.BinaryExpr)
	if !ok || cmp.Op != token.NEQ || !trimCallR06(cmp.X, helper.unit, v) {
		return nil
	}
	empty, ok := literalString(cmp.Y)
	if !ok || empty != "" {
		return nil
	}
	branch, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(branch.Results) != 1 {
		return nil
	}
	head, sep, ok := plusPayloadR06(branch.Results[0], body)
	if !ok || !trimCallR06(head, helper.unit, v) {
		return nil
	}
	fallbackReturn, ok := helper.decl.Body.List[2].(*ast.ReturnStmt)
	if !ok || len(fallbackReturn.Results) != 1 {
		return nil
	}
	fallbackExpr, ok := fallbackReturn.Results[0].(*ast.BinaryExpr)
	if !ok || fallbackExpr.Op != token.ADD || !sameID211(fallbackExpr.Y, body) {
		return nil
	}
	prefix, ok := literalString(fallbackExpr.X)
	if !ok || len(prefix) > 256 || !strings.HasSuffix(prefix, sep) {
		return nil
	}
	base := strings.TrimSuffix(prefix, sep)
	if base == "" {
		return nil
	}
	w := newContextR06(s, root, helper, pub, "environment_prefix")
	if w == nil {
		return nil
	}
	normalizer := canonicalMarkerExpr231(cmp.X)
	e := &EnvironmentContextR06{Key: envKey, BodyKey: key, Fallback: base, Separator: sep, ValueLocal: v.Name, Normalizer: normalizer, Condition: "lookup returns present=true; " + normalizer + " is nonempty and differs from " + strconv.Quote(base) + " for a difference from the source fallback payload; body fixed and calls normally complete. State this exact source-normalizer expression in the conditional explanation."}
	other := otherString241(base, "__audit_other_prefix__")
	for _, in := range []struct {
		present bool
		raw     string
	}{{true, base}, {true, " " + base + " "}, {true, " " + other + " "}, {false, ""}} {
		trim := strings.TrimSpace(in.raw)
		out := prefix + "payload"
		if in.present && trim != "" {
			out = trim + sep + "payload"
		}
		e.Cases = append(e.Cases, EnvironmentCaseR06{in.present, in.raw, trim, "payload", out, out != prefix+"payload"})
	}
	w.Environment = e
	w.Evidence = []Evidence{root.unit.evidence(root.decl), root.unit.evidence(hc), root.unit.evidence(read), helper.unit.evidence(helper.decl), helper.unit.evidence(a), helper.unit.evidence(g), helper.unit.evidence(fallbackReturn)}
	return w
}
func ordinaryErrorGuardR06(stmt ast.Stmt, err *ast.Ident) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return false
	}
	b, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ || !sameID211(b.X, err) || !namedBuiltinR03(b.Y, "nil") {
		return false
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	return ok && len(r.Results) == 1 && sameID211(r.Results[0], err)
}
func identityContextR06(s Snapshot, x *flowIndex211, method, guardName string) *HelperContextR06 {
	requirement, ok := s.Policy.Callers[method]
	if !ok || requirement.PublicKey == "" || requirement.Organization == "" || (requirement.Match != "all" && requirement.Match != "any") {
		return nil
	}
	root, ok := uniqueFunctionR06(x, method)
	if !ok || !responseResultR06(root) || root.decl.Type.Params.NumFields() != 0 || len(root.decl.Body.List) != 2 || !replayEntryFound(x.units, root.decl) {
		return nil
	}
	rg, ok := root.decl.Body.List[0].(*ast.IfStmt)
	if !ok || rg.Init == nil {
		return nil
	}
	ra, rc, ok := replayAssignedCallR04(rg.Init, 1)
	if !ok || len(rc.Args) != 0 {
		return nil
	}
	gn, ok := bareCallNameR06(rc)
	if !ok || gn != guardName {
		return nil
	}
	re, ok := replayAssignedIDR04(ra, 0)
	if !ok || !replayErrorGuardR04(rg, root.unit, re) {
		return nil
	}
	rr, ok := root.decl.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(rr.Results) != 1 {
		return nil
	}
	pc, ok := replayCallR04(rr.Results[0], 1)
	if !ok {
		return nil
	}
	pn, ok := bareCallNameR06(pc)
	if !ok {
		return nil
	}
	pub := publisherR06(s, x, pn)
	if pub == nil {
		return nil
	}
	if _, ok = argumentStringR06(pc.Args[0], root.unit); !ok {
		return nil
	}
	guard, ok := uniqueFunctionR06(x, guardName)
	if !ok || guard.decl.Type.Params.NumFields() != 0 || strings.Join(resultTypesR05(guard), ",") != "error" || len(guard.decl.Body.List) != 6 {
		return nil
	}
	locals := []*ast.Ident{}
	reads := []Evidence{}
	methods := []string{}
	for _, i := range []int{0, 2} {
		a, c, ok := replayAssignedCallR04(guard.decl.Body.List[i], 2)
		if !ok || len(c.Args) != 0 {
			return nil
		}
		m := sdkCallName(c, guard.unit.imports)
		if (m != "GetSenderPk" && m != "GetSenderOrgId") || len(methods) > 0 && m == methods[0] {
			return nil
		}
		v, vok := replayAssignedIDR04(a, 0)
		err, eok := replayAssignedIDR04(a, 1)
		if !vok || !eok || !ordinaryErrorGuardR06(guard.decl.Body.List[i+1], err) {
			return nil
		}
		locals = append(locals, v)
		reads = append(reads, guard.unit.evidence(c))
		methods = append(methods, m)
	}
	g, ok := guard.decl.Body.List[4].(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return nil
	}
	not, ok := g.Cond.(*ast.UnaryExpr)
	if !ok || not.Op != token.NOT {
		return nil
	}
	hc, ok := replayCallR04(not.X, 2)
	if !ok || !sameID211(hc.Args[0], locals[0]) || !sameID211(hc.Args[1], locals[1]) {
		return nil
	}
	hn, ok := bareCallNameR06(hc)
	if !ok {
		return nil
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return nil
	}
	deny, ok := replayCallR04(r.Results[0], 1)
	if !ok || !packageCall211(deny, guard.unit, "errors", "New") {
		return nil
	}
	if _, ok = literalString(deny.Args[0]); !ok {
		return nil
	}
	last, ok := guard.decl.Body.List[5].(*ast.ReturnStmt)
	if !ok || len(last.Results) != 1 || !namedBuiltinR03(last.Results[0], "nil") {
		return nil
	}
	helper, ok := uniqueFunctionR06(x, hn)
	if !ok || sourceDirectoryR04(guard.unit.file.Path) != sourceDirectoryR04(root.unit.file.Path) || len(helper.decl.Body.List) != 1 || strings.Join(resultTypesR05(helper), ",") != "bool" {
		return nil
	}
	params, order, ok := stringParams227(helper)
	if !ok || len(order) != 2 {
		return nil
	}
	hr, ok := helper.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(hr.Results) != 1 {
		return nil
	}
	b, ok := unparen217(hr.Results[0]).(*ast.BinaryExpr)
	if !ok || (b.Op != token.LOR && b.Op != token.LAND) {
		return nil
	}
	terms := []IdentityTermR06{}
	seen := map[*ast.Object]bool{}
	for _, expr := range []ast.Expr{b.X, b.Y} {
		cmp, ok := unparen217(expr).(*ast.BinaryExpr)
		if !ok || cmp.Op != token.EQL {
			return nil
		}
		var id *ast.Ident
		var literal string
		valid := false
		for _, pair := range [][2]ast.Expr{{cmp.X, cmp.Y}, {cmp.Y, cmp.X}} {
			a, aok := unparen217(pair[0]).(*ast.Ident)
			v, vok := literalString(unparen217(pair[1]))
			if aok && vok && params[a.Name] != nil && sameID211(a, params[a.Name]) {
				id, literal, valid = a, v, true
			}
		}
		if !valid || seen[id.Obj] {
			return nil
		}
		seen[id.Obj] = true
		i := 0
		if id.Name == order[1] {
			i = 1
		}
		expected := requirement.PublicKey
		if methods[i] == "GetSenderOrgId" {
			expected = requirement.Organization
		}
		if literal != expected {
			return nil
		}
		terms = append(terms, IdentityTermR06{id.Name, locals[i].Name, methods[i], literal, reads[i], helper.unit.evidence(cmp)})
	}
	w := newContextR06(s, root, helper, pub, "identity_predicate")
	if w == nil {
		return nil
	}
	identity := &IdentityContextR06{Guard: guardName, PolicyMatch: requirement.Match, Operator: b.Op.String(), Terms: terms}
	for _, pk := range []bool{false, true} {
		for _, org := range []bool{false, true} {
			allows := pk || org
			if b.Op == token.LAND {
				allows = pk && org
			}
			policy := pk && org
			if requirement.Match == "any" {
				policy = pk || org
			}
			identity.Cases = append(identity.Cases, IdentityCaseR06{pk, org, allows, policy})
		}
	}
	w.Identity = identity
	w.Assumptions = append(w.Assumptions, "Identity-read calls return the conditional matching strings with nil errors; this is not an observed or authentic identity.")
	w.Evidence = []Evidence{root.unit.evidence(root.decl), root.unit.evidence(rg), guard.unit.evidence(guard.decl), reads[0], guard.unit.evidence(guard.decl.Body.List[1]), reads[1], guard.unit.evidence(guard.decl.Body.List[3]), guard.unit.evidence(g), helper.unit.evidence(helper.decl)}
	return w
}
func validHelperSourceR06(s Snapshot) bool {
	return s.helperContextsR06 && sourceFixPins217(s) && sourcePolicyPins241(s) && Hash(JSON(s.Manifest)) == s.Digest && sdkReference(s).Status == "DECLARED_VERSION_MATCH"
}
func buildHelperContextsR06(s Snapshot) *helperContextIndexR06 {
	if !validHelperSourceR06(s) {
		return nil
	}
	x := functionContractIndexR05(s)
	if x == nil || x.names["bool"] != 0 {
		return nil
	}
	ref := sdkReference(s)
	if !strings.Contains(strings.ReplaceAll(ref.Methods["GetArgs"], " ", ""), "map[string][]byte") {
		return nil
	}
	index := &helperContextIndexR06{digest: s.Digest, policy: Hash(JSON(s.Policy)), sdk: ref.InterfaceSHA, contexts: []HelperContextR06{}}
	add := func(w *HelperContextR06) {
		if w == nil {
			return
		}
		ev := append([]Evidence{}, w.Evidence...)
		ev = append(ev, w.HelperEvidence, w.RootEvidence, w.Publisher.Declaration, w.Publisher.Write, w.Publisher.ErrorGuard, w.Publisher.Success)
		for _, e := range ev {
			if ValidateEvidence(s, e) != nil {
				return
			}
		}
		w.ID = "hc_" + Hash(JSON(w))[:32]
		index.contexts = append(index.contexts, *w)
	}
	for _, root := range x.ordered {
		add(environmentContextR06(s, x, root))
	}
	for method, guard := range s.Policy.Protected {
		add(identityContextR06(s, x, method, guard))
	}
	sort.Slice(index.contexts, func(i, j int) bool { return index.contexts[i].ID < index.contexts[j].ID })
	return index
}
func helperContextInputsR06(s Snapshot) []HelperContextR06 {
	if !validHelperSourceR06(s) {
		return nil
	}
	idx := s.helperContextIndexR06
	if idx == nil {
		idx = buildHelperContextsR06(s)
	}
	if idx == nil || idx.digest != s.Digest || idx.policy != Hash(JSON(s.Policy)) || idx.sdk != sdkReference(s).InterfaceSHA {
		return nil
	}
	return idx.contexts
}
func helperContextForFindingR06(s Snapshot, f Finding) *HelperContextR06 {
	if ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	var found *HelperContextR06
	for _, w := range helperContextInputsR06(s) {
		if (w.Environment == nil || f.Category != "CM-G02") && (w.Identity == nil || f.Category != "CM-G06") {
			continue
		}
		if !factOverlaps(w.HelperEvidence, f.Evidence) && !factOverlaps(w.RootEvidence, f.Evidence) {
			continue
		}
		if found != nil {
			return nil
		}
		copy := w
		found = &copy
	}
	return found
}
func helperIdentityLocalsR06(s Snapshot, f Finding) []identityLiteralLocal213 {
	w := helperContextForFindingR06(s, f)
	if w == nil || w.Identity == nil {
		return nil
	}
	out := []identityLiteralLocal213{}
	for _, t := range w.Identity.Terms {
		out = append(out, identityLiteralLocal213{t.Variable, t.Method, t.Reference, w.Identity.Guard, w.HelperEvidence, t.Read})
	}
	return out
}
func helperSDKDependencyR06(s Snapshot, f Finding) *SourceSDKDependency216 {
	w := helperContextForFindingR06(s, f)
	if w == nil {
		return nil
	}
	p := w.Publisher
	d := &SourceSDKDependency216{Actor: "HOST_CONDITIONAL_SDK_DEPENDENCY_VERIFIER", Policy: helperContextPolicyR06, SourceDigest: s.Digest, SDKStatus: sdkReference(s).Status, SDKInterfaceSHA: w.SDKInterfaceSHA, Helper: w.Helper, Caller: p.Function, SDKMethod: "PutState", SDKAliases: p.SDKAliases, HelperEvidence: w.HelperEvidence, CallerEvidence: p.Declaration, WriteEvidence: p.Write, ErrorGuard: p.ErrorGuard, Success: p.Success, Required: "All shown root/helper calls return normally; the publisher PutState returns nil error before source Success. Identity reads/environment conditions have separate conditional assumptions.", Scope: w.Scope}
	d.ID = "sd_" + Hash(JSON(d))[:32]
	return d
}

var environmentSameRunConfusionR06 = regexp.MustCompile(`(?:写入(?:账本)?的值|拟写值|持久化值)[^。；;\n，,]{0,20}(?:与|和)(?:返回响应|返回值|成功响应)[^。；;\n，,]{0,12}(?:不一致|不同)`)

func assertedHelperSpanR06(s Snapshot, text string, a, b int) bool {
	if !decimalIdentityAssertedR05(s, text, a, b) {
		return false
	}
	before := afterBoundary215(text[:a], "。；;\n，,")
	neg := regexp.MustCompile(`(?:不要求|无需|无须|不必)[ \t]*(?:满足|假设)?[ \t]*$`).FindStringIndex(before)
	if neg != nil && !criticismNegated215(before[:neg[0]]) {
		return false
	}
	part := text[a:b]
	inner := regexp.MustCompile(`(?:不一定|未必|并非|不是)(?:不一致|不同)`).FindStringIndex(part)
	return inner == nil || criticismNegated215(part[:inner[0]])
}

func helperContextFailuresR06(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	w := helperContextForFindingR06(s, f)
	if w == nil {
		return nil
	}
	out := []RepairFieldFailure{}
	if w.Environment != nil {
		e := w.Environment
		condition := false
		differenceClaim := regexp.MustCompile(`而非声明|而非[^。；;\n]{0,16}` + regexp.QuoteMeta(e.Fallback) + `|偏离声明行为|偏离声明`)
		normalizerPattern := strings.NewReplacer(`\(`, `\([ \t]*`, `\)`, `[ \t]*\)`).Replace(regexp.QuoteMeta(e.Normalizer))
		prefix := regexp.MustCompile(normalizerPattern + `[ \t]*(?:(?:非空[ \t]*(?:且|并且)|的值|处理后|须|必须)[ \t]*)?(?:不等于|!=|≠)[ \t"` + "`" + `]*` + regexp.QuoteMeta(e.Fallback) + `(?:[\s"` + "`" + `，,；;。]|$)`)
		for _, m := range prefix.FindAllStringIndex(f.Preconditions, 16) {
			if assertedHelperSpanR06(s, f.Preconditions, m[0], m[1]) {
				condition = true
			}
		}
		for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}} {
			if len(field.text) > 8192 {
				continue
			}
			for _, m := range environmentSameRunConfusionR06.FindAllStringIndex(field.text, 16) {
				if assertedHelperSpanR06(s, field.text, m[0], m[1]) {
					out = append(out, RepairFieldFailure{field.name, "ENV_HELPER_WRITE_RETURN_COMPARISON_UNRESOLVED_R06", field.text})
					break
				}
			}
			if !condition {
				for _, m := range differenceClaim.FindAllStringIndex(field.text, 16) {
					if assertedHelperSpanR06(s, field.text, m[0], m[1]) {
						out = append(out, RepairFieldFailure{"preconditions", "ENV_HELPER_EFFECTIVE_PREFIX_CONDITION_UNSPECIFIED_R06", f.Preconditions})
						break
					}
				}
			}
		}
	}
	if w.Identity != nil && len(f.Suggestion) <= 8192 && identityReplacement213.MatchString(f.Suggestion) {
		preserved := regexp.MustCompile(`保留[^。；;\n]{0,100}(?:PutState|publish|写入|写)[^。；;\n]{0,40}(?:错误|error)`).FindAllStringIndex(f.Suggestion, 16)
		ok := false
		for _, m := range preserved {
			ok = ok || runtimeTextAssertedForSource215(s, f.Suggestion, m[0], m[1])
		}
		if !ok {
			out = append(out, RepairFieldFailure{"suggestion", "IDENTITY_HELPER_ADVICE_WRITE_ERROR_HANDLING_UNSPECIFIED_R06", f.Suggestion})
		}
	}
	return out
}
