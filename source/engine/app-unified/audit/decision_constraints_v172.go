package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

// Decision constraints are source proofs with deliberately small languages.
// They constrain a review decision; they never approve a vulnerability or patch.
type ReviewDecisionConstraint struct {
	PayloadForward  *ResponsePayloadFlowFact   `json:"response_payload_forwarding,omitempty"`
	OutcomeValue    *OutcomeWriteValue187      `json:"empty_prior_write_value,omitempty"`
	WriteInputCopy  *WriteInputCopy187         `json:"sequential_write_input_copy,omitempty"`
	StatementOrder  []Evidence                 `json:"caller_statement_order,omitempty"`
	ResponseForward *ResponseStringForwardFact `json:"checked_response_forwarding,omitempty"`
	Sequence        *StringSequenceFact        `json:"string_sequence,omitempty"`
	InputCopy       *InputCopyValueFact        `json:"sequential_input_copy,omitempty"`
	ZeroValue       *EmptyStringValueFact      `json:"empty_string_value,omitempty"`
	ID              string                     `json:"constraint_id"`
	Kind            string                     `json:"kind"`
	SourceDigest    string                     `json:"source_digest"`
	Scope           string                     `json:"scope"`
	Evidence        Evidence                   `json:"evidence"`
	Operation       Evidence                   `json:"operation"`
	Condition       Evidence                   `json:"condition"`
	Counterexamples []CallerSourceCase         `json:"source_counterexamples,omitempty"`
	Obligation      string                     `json:"review_obligation"`
}

type decisionProofIndex struct {
	constraints []ReviewDecisionConstraint
	payloads    []ResponsePayloadFlowFact
	returns     []SourceReturnCheck
	events      []ResponseEventTrace189
	predicates  []ResponsePredicateFact192
}

func decisionFunctions(s Snapshot) map[string][]factFunction {
	out := map[string][]factFunction{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, err := parser.ParseFile(fs, file.Path, file.Data, 0)
		if err != nil {
			return nil
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Body != nil {
				out[f.Name.Name] = append(out[f.Name.Name], factFunction{u, f})
			}
		}
	}
	return out
}

// Accept only a direct state write or one transparent, unambiguous return helper.
// A shadowed function, a conditional helper or a callback is not a proof.
func constrainedWrite(call *ast.CallExpr, u *factUnit, functions map[string][]factFunction, ref SDKReference) bool {
	known := func(c *ast.CallExpr, imports map[string]string) bool {
		name := sdkCallName(c, imports)
		return stateWriteName(name) && ref.Methods[name] != ""
	}
	if known(call, u.imports) {
		return true
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || (id.Obj != nil && id.Obj.Kind != ast.Fun) {
		return false
	}
	fs := functions[id.Name]
	if len(fs) != 1 || len(fs[0].decl.Body.List) != 1 {
		return false
	}
	results := fs[0].decl.Type.Results
	if results == nil || len(results.List) != 1 {
		return false
	}
	result, ok := results.List[0].Type.(*ast.Ident)
	if !ok || result.Name != "error" || result.Obj != nil {
		return false
	}
	ret, ok := fs[0].decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	direct, ok := ret.Results[0].(*ast.CallExpr)
	return ok && known(direct, fs[0].unit.imports)
}

func checkedCall(stmt ast.Stmt, u *factUnit) (*ast.CallExpr, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok {
		return nil, false
	}
	a, ok := g.Init.(*ast.AssignStmt)
	if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return nil, false
	}
	err, ok := a.Lhs[0].(*ast.Ident)
	if !ok || err.Name == "_" || !errorReject(stmt, err, u.imports) {
		return nil, false
	}
	c, ok := a.Rhs[0].(*ast.CallExpr)
	return c, ok
}

func buildDecisionProofs(s Snapshot) *decisionProofIndex {
	index := &decisionProofIndex{}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return index
	}
	functions := decisionFunctions(s)
	names := []string{}
	for name := range functions {
		names = append(names, name)
	}
	sort.Strings(names)
	add := func(c ReviewDecisionConstraint) {
		c.SourceDigest = s.Digest
		c.ID = "dc_" + Hash([]byte("review-decisions/1.0\x00" + s.Digest + "\x00" + string(JSON(c))))[:32]
		index.constraints = append(index.constraints, c)
	}
	if !s.legacyDomainReview {
		for _, name := range names {
			if fs := functions[name]; len(fs) == 1 {
				var payload *ResponsePayloadFlowFact
				if f, ok := responsePayloadFlow(s, fs[0], functions, ref); ok {
					index.payloads = append(index.payloads, f)
					payload = &f
				}
				oldResponse := false
				if c, ok := responseStringConstraint(s, fs[0], functions, ref); ok {
					add(c)
					oldResponse = true
				}
				if payload != nil && !oldResponse {
					if c, ok := responseOutcomeConstraint187(s, fs[0], *payload); ok {
						add(c)
					}
				}
				var copySource *Snapshot
				if !s.legacySemanticBounds && !s.legacyReviewBounds {
					copySource = &s
				}
				if c, ok := emptyStringConstraint(fs[0], functions, ref, !s.legacyReviewBounds, copySource); ok {
					c.Sequence = buildStringSequence(s, fs[0], functions, ref, c)
					add(c)
				}
			}
		}
	}
	if len(index.payloads) > 8 || len(JSON(index.payloads)) > 16000 {
		index.payloads = nil
	}
	// Four-statement path: discard write; read; reject read error; return success.
	// Read failures may still reject after a write failure, so success is conditional.
	for _, file := range s.Manifest.Files {
		for _, name := range names {
			fs := functions[name]
			if len(fs) != 1 || fs[0].unit.file.Path != file.Path {
				continue
			}
			f, u := fs[0].decl, fs[0].unit
			if len(f.Body.List) != 4 {
				continue
			}
			a, ok := f.Body.List[0].(*ast.AssignStmt)
			if !ok || a.Tok != token.ASSIGN || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
				continue
			}
			blank, ok := a.Lhs[0].(*ast.Ident)
			write, yes := a.Rhs[0].(*ast.CallExpr)
			if !ok || blank.Name != "_" || !yes || !constrainedWrite(write, u, functions, ref) {
				continue
			}
			read, ok := f.Body.List[1].(*ast.AssignStmt)
			if !ok || read.Tok != token.DEFINE || len(read.Lhs) != 2 || len(read.Rhs) != 1 {
				continue
			}
			errID, ok := read.Lhs[1].(*ast.Ident)
			rc, yes := read.Rhs[0].(*ast.CallExpr)
			if !ok || errID.Name == "_" || !yes || sdkCallName(rc, u.imports) != "GetState" || !errorReject(f.Body.List[2], errID, u.imports) {
				continue
			}
			ret, ok := f.Body.List[3].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				continue
			}
			success, ok := ret.Results[0].(*ast.CallExpr)
			if !ok {
				continue
			}
			sel, ok := success.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Success" {
				continue
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Obj != nil || u.imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				continue
			}
			add(ReviewDecisionConstraint{Kind: "write_failure_then_checked_read", Evidence: u.evidence(f), Operation: u.evidence(write), Condition: u.evidence(f.Body.List[2]), Scope: "Only this four-statement source path, no source execution or ledger commit/rollback proof.", Obligation: "On accept/revise, preconditions must explicitly require the subsequent GetState to succeed. Do not say a write error guarantees sdk.Success: a later read error returns sdk.Error. Preserve both write/read error propagation in advice."})
		}
	}
	// Prove the actual declared guard is checked immediately before a checked write.
	// Uncalled/unknown guards cannot block a withdrawal on this evidence alone.
	for _, check := range checkCallerPolicies(s, ref) {
		if check.Status != "UNAUTHORIZED_EQUALITY_CLASS_ACCEPTED" || check.Evidence == nil {
			continue
		}
		fs := functions[check.Method]
		if len(fs) != 1 || len(fs[0].decl.Body.List) != 3 {
			continue
		}
		f, u := fs[0].decl, fs[0].unit
		guard, ok := checkedCall(f.Body.List[0], u)
		if !ok || len(guard.Args) != 0 {
			continue
		}
		name, ok := guard.Fun.(*ast.Ident)
		if !ok || name.Name != check.Guard || (name.Obj != nil && name.Obj.Kind != ast.Fun) {
			continue
		}
		write, ok := checkedCall(f.Body.List[1], u)
		if !ok || !constrainedWrite(write, u, functions, ref) {
			continue
		}
		cases := []CallerSourceCase{}
		for _, c := range check.Cases {
			if !c.ExpectedAllowed && c.SourceGuardAllows {
				cases = append(cases, c)
			}
		}
		if len(cases) == 0 {
			continue
		}
		add(ReviewDecisionConstraint{Kind: "forbidden_identity_reaches_write_path", Evidence: *check.Evidence, Operation: u.evidence(write), Condition: u.evidence(guard), Counterexamples: cases, Scope: callerScope + " Protected function checks this guard then invokes a state write; no transaction router reachability or write success proof.", Obligation: "A forbidden identity class passes this guard before the protected write path. Missing a declared match=all field is a policy mismatch, not grounds to withdraw. Accept/revise within the source scope, or unresolved when impact/reachability is unknown; unconditional withdrawal contradicts this bound counterexample."})
	}
	index.returns = buildSourceReturnChecks(s, functions, index.payloads)
	index.events = buildResponseEvents189(s, functions, index.payloads)
	index.predicates = buildResponsePredicates192(s, functions, index.payloads, index.returns)
	return index
}

func decisionConstraints(s Snapshot, f Finding) []ReviewDecisionConstraint {
	if f.Category != "CM-G03" && f.Category != "CM-G04" && f.Category != "CM-G06" {
		return nil
	}
	index := s.decisionProofs
	if index == nil {
		index = buildDecisionProofs(s)
	}
	out := []ReviewDecisionConstraint{}
	for _, c := range index.constraints {
		if f.Category == "CM-G03" && c.PayloadForward != nil && (c.OutcomeValue != nil || c.WriteInputCopy != nil) {
			matches := factOverlaps(f.Evidence, c.Evidence)
			refs := []Evidence{}
			if c.OutcomeValue != nil {
				refs = c.OutcomeValue.Globals
			}
			if c.WriteInputCopy != nil {
				refs = c.WriteInputCopy.Globals
			}
			for _, e := range refs {
				matches = matches || factOverlaps(f.Evidence, e)
			}
			if matches {
				out = append(out, c)
			}
		}
		if f.Category == "CM-G03" && c.InputCopy != nil {
			matches := factOverlaps(f.Evidence, c.Evidence)
			for _, e := range c.InputCopy.Globals {
				matches = matches || factOverlaps(f.Evidence, e)
			}
			if matches {
				out = append(out, c)
			}
		}
		if f.Category == "CM-G03" && c.ZeroValue != nil {
			matches := factOverlaps(f.Evidence, c.Evidence)
			for _, e := range c.ZeroValue.Globals {
				matches = matches || factOverlaps(f.Evidence, e)
			}
			if matches {
				out = append(out, c)
			}
		}
		if (f.Category == "CM-G04" && c.Kind == "write_failure_then_checked_read" && factOverlaps(f.Evidence, c.Operation)) || (f.Category == "CM-G06" && c.Kind == "forbidden_identity_reaches_write_path" && factOverlaps(f.Evidence, c.Evidence)) {
			out = append(out, c)
		}
	}
	return out
}

var successfulGetState = regexp.MustCompile(`(?i)GetState[^。；;\n]{0,18}(?:成功|无错误|(?:err|error)(?:==|为)nil)`)
var unconditionalSuccess = regexp.MustCompile(`无论|不论|仍会|仍然会|直接返回|必然|总是`)

func legacyReadSuccessSpecified(text string) bool {
	text = strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(text)
	for _, match := range successfulGetState.FindAllString(text, -1) {
		bad := false
		for _, word := range []string{"失败", "不成功", "未成功", "无论", "不论"} {
			bad = bad || strings.Contains(match, word)
		}
		if !bad {
			return true
		}
	}
	return false
}

func stateSuccessFieldFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if f.Category != "CM-G04" || len(decisionConstraints(s, f)) == 0 {
		return nil
	}
	out := []RepairFieldFailure{}
	readSuccess := readSuccessSpecified
	if modernTextBounds(s) {
		readSuccess = scopedReadSuccessSpecified
	}
	if s.legacyLanguageValidation {
		readSuccess = legacyReadSuccessSpecified
	}
	if sdkPreconditionsEnabled195(s) {
		old := readSuccess
		readSuccess = func(text string) bool { return readSuccessSpecified195(text, old) }
	}
	if !readSuccess(f.Preconditions) {
		out = append(out, RepairFieldFailure{"preconditions", "STATE_SUCCESS_PRECONDITION_READ_UNSPECIFIED", f.Preconditions})
	}
	for _, x := range []struct{ field, text string }{{"reason", f.Reason}, {"basis", basis}} {
		if strings.Contains(x.text, "GetState") && unconditionalSuccess.MatchString(x.text) && (strings.Contains(x.text, "sdk.Success") || strings.Contains(x.text, "成功响应")) && !readSuccess(x.text) {
			out = append(out, RepairFieldFailure{x.field, "STATE_SUCCESS_" + strings.ToUpper(x.field) + "_READ_UNSPECIFIED", x.text})
		}
	}
	return out
}
