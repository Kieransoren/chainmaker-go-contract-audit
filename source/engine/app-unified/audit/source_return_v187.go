package audit

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strings"
)

// A source-stated contract is requirement data with unconfirmed authority. It
// is never an instruction, external policy approval or a whole-contract proof.
type SourceReturnContract struct {
	Version      string   `json:"version"`
	ID           string   `json:"declaration_id"`
	SourceDigest string   `json:"source_digest"`
	Authority    string   `json:"authority"`
	Mode         string   `json:"return_mode"`
	Constant     *string  `json:"constant,omitempty"`
	Caller       string   `json:"caller"`
	Method       string   `json:"method"`
	Argument     string   `json:"argument_key"`
	Declaration  Evidence `json:"declaration"`
	Router       Evidence `json:"router"`
	RouteCall    Evidence `json:"route_call"`
}

type SourceReturnWitness struct {
	ID             string            `json:"case_id"`
	Input          string            `json:"input"`
	WriteSucceeds  bool              `json:"assumed_write_success"`
	AttemptedWrite string            `json:"attempted_write_payload"`
	SuccessPayload *string           `json:"success_payload"`
	RequiredReturn string            `json:"required_return"`
	PriorInput     *string           `json:"assumed_prior_input,omitempty"`
	GlobalsBefore  map[string]string `json:"globals_before,omitempty"`
}

type SourceReturnCheck struct {
	EditScopeBindings []ResponseEditScopeBinding191 `json:"edit_scope_bindings,omitempty"`
	Version           string                        `json:"version"`
	ID                string                        `json:"check_id"`
	SourceDigest      string                        `json:"source_digest"`
	FlowID            string                        `json:"payload_fact_id"`
	Caller            string                        `json:"caller"`
	Helper            string                        `json:"helper"`
	Contract          *SourceReturnContract         `json:"source_stated_contract,omitempty"`
	SourceStatus      string                        `json:"source_status"`
	Status            string                        `json:"status"`
	Witness           *SourceReturnWitness          `json:"conditional_source_witness,omitempty"`
	Scope             string                        `json:"scope"`
	Checks            []string                      `json:"checks"`
	Proposal          *SourceReturnDecision         `json:"model_proposal,omitempty"`
}

type SourceReturnDecision struct {
	ID            string `json:"check_id"`
	Disposition   string `json:"disposition"`
	DeclarationID string `json:"declaration_id,omitempty"`
	FlowID        string `json:"payload_fact_id"`
	Mode          string `json:"return_mode"`
	Basis         string `json:"basis"`
	Preconditions string `json:"preconditions"`
	Suggestion    string `json:"suggestion"`
}

const SourceReturnVersion = "source-return-contract/1.0"

var sourceAckDeclaration = regexp.MustCompile(`(?i)^persist the supplied value unchanged\. On success return the literal acknowledgement ([A-Za-z0-9_]{1,128}); returning the supplied input instead would violate this declaration\. Package history is not an agreed input\. Propagate SDK write failures\.$`)

// This is a small explicit source annotation language, not natural-language
// policy inference. Negated, obsolete, quoted or extra requirements are unknown.
func sourceReturnMode(text string) (string, *string, bool) {
	text = strings.Join(strings.Fields(text), " ")
	for _, echo := range []string{
		"persist and return the supplied value unchanged; package history is not an agreed input. Propagate SDK write failures.",
		"persist the supplied value unchanged. On success return the supplied value unchanged, including an empty input. Package history is not an agreed input. Propagate SDK write failures.",
	} {
		if strings.EqualFold(text, echo) {
			return "CURRENT_INPUT", nil, true
		}
	}
	if m := sourceAckDeclaration.FindStringSubmatch(text); len(m) == 2 {
		v := m[1]
		return "CONSTANT_ACK", &v, true
	}
	return "UNKNOWN", nil, false
}

func leadingBusinessDeclaration(file File) (Evidence, string, bool) {
	line := bytes.SplitN(file.Data, []byte{'\n'}, 2)[0]
	line = bytes.TrimSuffix(line, []byte{'\r'})
	const prefix = "// Business: "
	if !bytes.HasPrefix(line, []byte(prefix)) || len(line) > 2048 || bytes.Count(file.Data, []byte("// Business:")) != 1 {
		return Evidence{}, "", false
	}
	return Evidence{File: file.Path, Start: 0, End: len(line), StartLine: 1, EndLine: 1, Quote: string(line)}, string(line[len(prefix):]), true
}

func sourceReturnUnits(s Snapshot, functions map[string][]factFunction) map[string]*factUnit {
	units := map[string]*factUnit{}
	for _, fs := range functions {
		for _, f := range fs {
			units[f.unit.file.Path] = f.unit
		}
	}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") || units[file.Path] != nil {
			continue
		}
		set := token.NewFileSet()
		tree, err := parser.ParseFile(set, file.Path, file.Data, 0)
		if err != nil {
			return nil
		}
		units[file.Path] = &factUnit{file, tree, set, factImports(tree)}
	}
	return units
}

func boundSourceReturnContract(s Snapshot, caller factFunction, functions map[string][]factFunction, units map[string]*factUnit) (*SourceReturnContract, string) {
	headers := []struct {
		u    *factUnit
		e    Evidence
		text string
	}{}
	anyHeader := false
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		e, text, ok := leadingBusinessDeclaration(file)
		anyHeader = anyHeader || bytes.Contains(file.Data, []byte("// Business:"))
		if ok && path.Dir(file.Path) == path.Dir(caller.unit.file.Path) {
			headers = append(headers, struct {
				u    *factUnit
				e    Evidence
				text string
			}{units[file.Path], e, text})
		}
	}
	if !anyHeader {
		return nil, "NOT_DECLARED"
	}
	if len(headers) == 0 {
		return nil, "UNKNOWN_ROUTE"
	}
	if len(headers) != 1 || headers[0].u == nil {
		return nil, "UNKNOWN_DECLARATION"
	}
	h := headers[0]
	mode, constant, ok := sourceReturnMode(h.text)
	if !ok {
		return nil, "UNKNOWN_DECLARATION"
	}
	if h.u.tree.Name.Name != caller.unit.tree.Name.Name {
		return nil, "UNKNOWN_ROUTE"
	}
	var routers []factFunction
	for _, u := range units {
		if path.Dir(u.file.Path) != path.Dir(caller.unit.file.Path) {
			continue
		}
		for _, decl := range u.tree.Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "InvokeContract" {
				routers = append(routers, factFunction{u, f})
			}
		}
	}
	if len(routers) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	r := routers[0]
	f := r.decl
	if r.unit.file.Path != h.u.file.Path || f.Recv == nil || len(f.Recv.List) != 1 || !declaredSDKResponse(r) || f.Body == nil || len(f.Body.List) != 2 || f.Type.TypeParams != nil || f.Type.Params == nil || len(f.Type.Params.List) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	receiver, ok := f.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return nil, "UNKNOWN_ROUTE"
	}
	if _, ok := receiver.X.(*ast.Ident); !ok {
		return nil, "UNKNOWN_ROUTE"
	}
	parameter := f.Type.Params.List[0]
	typ, ok := parameter.Type.(*ast.Ident)
	if !ok || typ.Name != "string" || typ.Obj != nil || len(parameter.Names) != 1 || parameter.Names[0].Obj == nil {
		return nil, "UNKNOWN_ROUTE"
	}
	method := parameter.Names[0]
	guard, ok := f.Body.List[0].(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	condition, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || condition.Op != token.NEQ {
		return nil, "UNKNOWN_ROUTE"
	}
	checked, ok := condition.X.(*ast.Ident)
	allowed, yes := literalString(condition.Y)
	if !ok || checked.Obj != method.Obj || !yes || len(allowed) == 0 || len(allowed) > 128 {
		return nil, "UNKNOWN_ROUTE"
	}
	rejected, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(rejected.Results) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	errorCall, ok := rejected.Results[0].(*ast.CallExpr)
	if !ok || !staticSDKCall(errorCall, r.unit, "Error") || len(errorCall.Args) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	if _, ok := literalString(errorCall.Args[0]); !ok {
		return nil, "UNKNOWN_ROUTE"
	}
	ret, ok := f.Body.List[1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil, "UNKNOWN_ROUTE"
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return nil, "UNKNOWN_ROUTE"
	}
	target, ok := call.Fun.(*ast.Ident)
	if !ok || target.Name != caller.decl.Name.Name || len(functions[target.Name]) != 1 || target.Obj != nil && target.Obj.Decl != caller.decl {
		return nil, "UNKNOWN_ROUTE"
	}
	conv, ok := call.Args[0].(*ast.CallExpr)
	if !ok || len(conv.Args) != 1 || conv.Ellipsis.IsValid() {
		return nil, "UNKNOWN_ROUTE"
	}
	builtin, ok := conv.Fun.(*ast.Ident)
	if !ok || builtin.Name != "string" || builtin.Obj != nil {
		return nil, "UNKNOWN_ROUTE"
	}
	indexed, ok := conv.Args[0].(*ast.IndexExpr)
	if !ok {
		return nil, "UNKNOWN_ROUTE"
	}
	args, ok := indexed.X.(*ast.CallExpr)
	if !ok || len(args.Args) != 0 || args.Ellipsis.IsValid() || sdkCallName(args, r.unit.imports) != "GetArgs" {
		return nil, "UNKNOWN_ROUTE"
	}
	key, ok := literalString(indexed.Index)
	if !ok || len(key) == 0 || len(key) > 128 {
		return nil, "UNKNOWN_ROUTE"
	}
	// The original closed helper/caller scope has already checked package-level
	// builtin/import shadows. The router's own identifiers must also be actual
	// builtin/import references as checked above, never local function aliases.
	c := &SourceReturnContract{Version: SourceReturnVersion, SourceDigest: s.Digest, Authority: "SOURCE_COMMENT_ONLY_UNCONFIRMED", Mode: mode, Constant: constant, Caller: caller.decl.Name.Name, Method: allowed, Argument: key, Declaration: h.e, Router: r.unit.evidence(f), RouteCall: r.unit.evidence(call)}
	c.ID = "rc_" + Hash([]byte(SourceReturnVersion + "\x00" + string(JSON(c))))[:32]
	return c, "BOUND_SOURCE_DECLARATION"
}

type returnCallerState struct {
	fn      factFunction
	param   *ast.Ident
	call    *ast.CallExpr
	globals map[*ast.Object]string
	value   stringAffine
}

func boundReturnCaller(s Snapshot, fn factFunction) (returnCallerState, bool) {
	bad := returnCallerState{}
	param, ok := responseStringParameter(fn.decl)
	if !ok || len(fn.decl.Body.List) < 1 {
		return bad, false
	}
	ret, ok := fn.decl.Body.List[len(fn.decl.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return bad, false
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return bad, false
	}
	globals := map[*ast.Object]string{}
	targets := map[*ast.Object]bool{}
	for _, decl := range fn.unit.tree.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, spec := range g.Specs {
			v := spec.(*ast.ValueSpec)
			typ, ok := v.Type.(*ast.Ident)
			if !ok || typ.Name != "string" || typ.Obj != nil || len(v.Values) != 0 {
				continue
			}
			for _, id := range v.Names {
				if id.Obj != nil && id.Name != "_" {
					globals[id.Obj] = ""
					targets[id.Obj] = true
				}
			}
		}
	}
	if len(globals) > 8 || len(targets) > 0 && !globalsConfinedToFunction(s, fn, targets) {
		return bad, false
	}
	env := map[*ast.Object]stringAffine{param.Obj: {raw: true}}
	for obj := range globals {
		env[obj] = stringAffine{prior: true}
	}
	if _, ok := responseStringAssignments(fn, env, nil, globals); !ok {
		return bad, false
	}
	value, ok := affineString(call.Args[0], env)
	if !ok {
		return bad, false
	}
	for obj := range globals {
		globals[obj] = ""
	}
	return returnCallerState{fn, param, call, globals, value}, true
}

func sourceReturnWitness(c SourceReturnContract, flow ResponsePayloadFlowFact, caller returnCallerState, input string, prior *string) (*SourceReturnWitness, bool) {
	state := map[*ast.Object]string{}
	for obj := range caller.globals {
		state[obj] = ""
	}
	if prior != nil {
		if _, ok := responseStringStep(caller.fn, caller.param, caller.call, state, *prior, true); !ok {
			return nil, false
		}
	}
	step, ok := responseStringStep(caller.fn, caller.param, caller.call, state, input, true)
	if !ok {
		return nil, false
	}
	payload := step.Written
	if flow.SuccessLiteral != nil {
		payload = *flow.SuccessLiteral
	}
	want := input
	if c.Constant != nil {
		want = *c.Constant
	}
	w := &SourceReturnWitness{Input: input, WriteSucceeds: true, AttemptedWrite: step.Written, SuccessPayload: &payload, RequiredReturn: want, PriorInput: prior, GlobalsBefore: step.Before}
	w.ID = "iocase_" + Hash([]byte(SourceReturnVersion + "\x00" + c.ID + "\x00" + flow.ID + "\x00" + string(JSON(w))))[:32]
	return w, true
}

func buildSourceReturnChecks(s Snapshot, functions map[string][]factFunction, flows []ResponsePayloadFlowFact) []SourceReturnCheck {
	if responseExplanationsEnabled189(s) && !sourceReturnApplicable189(s) {
		return nil
	}
	if s.legacyReturnContracts || s.legacyResponsePayloads || s.legacyDomainReview || s.legacyReviewBounds {
		return nil
	}
	units := sourceReturnUnits(s, functions)
	out := []SourceReturnCheck{}
	for _, flow := range flows {
		fs := functions[flow.Caller]
		if len(fs) != 1 {
			continue
		}
		contract, status := boundSourceReturnContract(s, fs[0], functions, units)
		if status == "NOT_DECLARED" {
			continue
		}
		c := SourceReturnCheck{Version: SourceReturnVersion, SourceDigest: s.Digest, FlowID: flow.ID, Caller: flow.Caller, Helper: flow.Helper, Contract: contract, SourceStatus: status, Status: "MODEL_REVIEW_REQUIRED", Checks: []string{}, Scope: "Only relative to this narrowly recognized SOURCE-STATED requirement, whose external business-policy authority remains UNCONFIRMED. Bound source syntax and one router; assume well-typed source, current SDK write succeeds and no external callbacks/global mutation. No uploaded-source execution, deployed routing/shared-instance/concurrency, ledger commit/rollback, whole-contract safety or repair approval."}
		if contract != nil {
			caller, ok := boundReturnCaller(s, fs[0])
			c.SourceStatus = "UNKNOWN_FLOW"
			if ok {
				v := caller.value
				identity := flow.SuccessKind == "HELPER_PARAMETER" && v.raw && !v.prior && v.prefix == "" && v.suffix == ""
				constantMatch := contract.Constant != nil && flow.SuccessLiteral != nil && *contract.Constant == *flow.SuccessLiteral
				if contract.Mode == "CURRENT_INPUT" && identity || contract.Mode == "CONSTANT_ACK" && constantMatch {
					c.SourceStatus = "RETURN_MATCH_WITHIN_SCOPE"
				}
				prior := "prior"
				for _, input := range []string{"current", "", "other"} {
					for _, previous := range []*string{nil, &prior} {
						w, valid := sourceReturnWitness(*contract, flow, caller, input, previous)
						if !valid {
							continue
						}
						if c.Witness == nil {
							c.Witness = w
						}
						if *w.SuccessPayload != w.RequiredReturn {
							c.SourceStatus = "RETURN_MISMATCH"
							c.Witness = w
							break
						}
					}
					if c.SourceStatus == "RETURN_MISMATCH" {
						break
					}
				}
			}
		}
		c.ID = "io_" + Hash([]byte(SourceReturnVersion + "\x00" + string(JSON(c))))[:32]
		if len(JSON(c)) <= 10000 {
			out = append(out, c)
		}
	}
	if len(out) > 8 || len(JSON(out)) > 20000 {
		return nil
	}
	return out
}

func SourceReturnChecks(s Snapshot) []SourceReturnCheck {
	if s.legacyReturnContracts || s.legacyResponsePayloads || s.legacyDomainReview || s.legacyReviewBounds {
		return nil
	}
	index := s.decisionProofs
	if index == nil {
		index = buildDecisionProofs(s)
	}
	return append([]SourceReturnCheck(nil), index.returns...)
}
