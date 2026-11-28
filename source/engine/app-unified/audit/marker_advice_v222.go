package audit

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"regexp"
)

const MarkerAdvicePolicy222 = "source-bound-nonempty-marker-advice/1.0"

// These records describe a finite string expression and a source input domain.
// The witness is a host countermodel, not contract/patch execution or a commit proof.
type MarkerInputDomain222 struct {
	Policy         string            `json:"policy"`
	SourceDigest   string            `json:"source_digest"`
	Function       Evidence          `json:"function"`
	MarkerWrite    Evidence          `json:"marker_write"`
	Status         string            `json:"status"`
	NonemptyGuard  *Evidence         `json:"nonempty_identifier_guard,omitempty"`
	AdmittedInputs map[string]string `json:"admitted_input_countermodel,omitempty"`
	Scope          string            `json:"scope"`
}
type MarkerAdvice222 struct {
	Replacement231   *MarkerReplacement231 `json:"source_bound_replacement231,omitempty"`
	Policy           string                `json:"policy"`
	SourceDigest     string                `json:"source_digest"`
	CheckID          string                `json:"check_id"`
	SuggestionDigest string                `json:"suggestion_digest"`
	Start            int                   `json:"start"`
	End              int                   `json:"end"`
	Quote            string                `json:"quote"`
	Expression       string                `json:"expression,omitempty"`
	Status           string                `json:"status"`
	Counterexample   map[string]string     `json:"input_countermodel,omitempty"`
	MarkerValue      *string               `json:"countermodel_marker_value,omitempty"`
	Scope            string                `json:"scope"`
}

const markerDomainScope222 = "Source-bound string parameters and closed straight-line SDK subset; all modeled reads initially empty and SDK errors nil, ordinary expression evaluation completes. No source execution, chain acceptance, atomicity, external reachability or whole-patch proof. An added ID restriction or model precondition is not an original-source guard."

func emptyMarkerCause222(c BusinessCheck) bool {
	for _, cause := range c.Causes {
		if cause.Code == "EMPTY_MARKER_WRITE" {
			return true
		}
		// A damaged version/path must fail the subsequent source proof, never
		// turn off validation of an already declared empty-input cause.
		if cause.Code == emptyMarkerInputCause226 {
			return true
		}
	}
	return false
}

// Bind to the unique original declaration and the actual empty marker write.
// Suggestions and cached report fields cannot supply their own input-domain proof.
func markerSource222(s Snapshot, c BusinessCheck, f factFunction) (*ast.CallExpr, map[string]*ast.Ident, bool) {
	if c.ReceiverR02 != nil {
		return receiverMarkerSourceR02(s, c, f)
	}
	if c.Delegation != nil {
		return delegatedReplayMarkerSource(s, c, f)
	}
	if c.HelperR04 != nil {
		return replayHelperMarkerSourceR04(s, c, f)
	}
	if !s.sdkPaths222 || c.SourceStatus == "UNSUPPORTED_FLOW" || !emptyMarkerCause222(c) ||
		c.Evidence == nil || f.decl.Body == nil || f.decl.Name.Name != c.Function ||
		!boundReplayCheckVersion226(s, c) ||
		s.Policy.Replays[c.Function] != c.Requirement || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest ||
		string(JSON(f.unit.evidence(f.decl))) != string(JSON(c.Evidence)) || ValidateEvidence(s, *c.Evidence) != nil {
		return nil, nil, false
	}
	params := map[string]*ast.Ident{}
	if f.decl.Type.Params == nil {
		return nil, nil, false
	}
	for _, field := range f.decl.Type.Params.List {
		typ, ok := field.Type.(*ast.Ident)
		if !ok || typ.Obj != nil || typ.Name != "string" {
			return nil, nil, false
		}
		for _, id := range field.Names {
			params[id.Name] = id
		}
	}
	id := params[c.Requirement.Identifier]
	if id == nil || id.Obj == nil {
		return nil, nil, false
	}
	var write *ast.CallExpr
	valid := true
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range a.Lhs {
				if x, ok := lhs.(*ast.Ident); ok && x.Obj == id.Obj {
					valid = false
				}
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || sdkCallName(call, f.unit.imports) != "PutState" || len(call.Args) != 3 {
			return true
		}
		ns, nok := literalString(call.Args[0])
		key, kok := call.Args[1].(*ast.Ident)
		value, vok := literalString(call.Args[2])
		dynamicEmpty := sourceMarkerInputPathMatches226(s, c, f, call)
		if nok && ns == c.Requirement.Namespace && kok && key.Obj == id.Obj && key.Name == id.Name && (vok && value == "" || dynamicEmpty) {
			if write != nil {
				valid = false
			}
			write = call
		}
		return true
	})
	if !valid || write == nil {
		return nil, nil, false
	}
	return write, params, true
}

// Unknown is deliberate: inability to evaluate a path never proves rejection.
type markerValue222 struct {
	kind    string
	text    string
	integer int
	boolean bool
}

func markerEval222(e ast.Expr, env map[*ast.Object]markerValue222, budget *int) markerValue222 {
	*budget--
	if *budget < 0 || e == nil {
		return markerValue222{}
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return markerEval222(x.X, env, budget)
	case *ast.BasicLit:
		if str, ok := literalString(x); ok {
			return markerValue222{kind: "string", text: str}
		}
		if x.Kind == token.INT && x.Value == "0" {
			return markerValue222{kind: "int"}
		}
	case *ast.Ident:
		if x.Obj != nil {
			return env[x.Obj]
		}
		switch x.Name {
		case "nil":
			return markerValue222{kind: "nil"}
		case "true":
			return markerValue222{kind: "bool", boolean: true}
		case "false":
			return markerValue222{kind: "bool"}
		}
	case *ast.UnaryExpr:
		v := markerEval222(x.X, env, budget)
		if x.Op == token.NOT && v.kind == "bool" {
			v.boolean = !v.boolean
			return v
		}
	case *ast.CallExpr:
		id, ok := x.Fun.(*ast.Ident)
		if ok && id.Obj == nil && id.Name == "len" && len(x.Args) == 1 && !x.Ellipsis.IsValid() {
			v := markerEval222(x.Args[0], env, budget)
			if v.kind == "string" {
				return markerValue222{kind: "int", integer: len(v.text)}
			}
		}
	case *ast.BinaryExpr:
		a, b := markerEval222(x.X, env, budget), markerEval222(x.Y, env, budget)
		if x.Op == token.LOR && (a.kind == "bool" && a.boolean || b.kind == "bool" && b.boolean) {
			return markerValue222{kind: "bool", boolean: true}
		}
		if x.Op == token.LAND && (a.kind == "bool" && !a.boolean || b.kind == "bool" && !b.boolean) {
			return markerValue222{kind: "bool"}
		}
		if a.kind == "" || a.kind != b.kind {
			return markerValue222{}
		}
		if x.Op == token.ADD && a.kind == "string" {
			return markerValue222{kind: "string", text: a.text + b.text}
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			eq := a == b
			if x.Op == token.NEQ {
				eq = !eq
			}
			return markerValue222{kind: "bool", boolean: eq}
		}
		if a.kind == "bool" && (x.Op == token.LAND || x.Op == token.LOR) {
			return markerValue222{kind: "bool", boolean: a.boolean && b.boolean || x.Op == token.LOR && (a.boolean || b.boolean)}
		}
	}
	return markerValue222{}
}

func markerInputDomain222(s Snapshot, c BusinessCheck, f factFunction) *MarkerInputDomain222 {
	if c.ReceiverR02 != nil {
		return receiverMarkerDomainR02(s, c, f)
	}
	if c.Delegation != nil {
		return delegatedReplayMarkerDomain(s, c, f)
	}
	if c.HelperR04 != nil {
		if a := replayHelperBoundR04(s, c); a != nil && string(JSON(f.unit.evidence(f.decl))) == string(JSON(a.root.unit.evidence(a.root.decl))) {
			return replayHelperDomainR04(a, c)
		}
		return nil
	}
	write, params, ok := markerSource222(s, c, f)
	if !ok {
		return nil
	}
	d := &MarkerInputDomain222{Policy: markerAdvicePolicy226(c), SourceDigest: s.Digest, Function: f.unit.evidence(f.decl), MarkerWrite: f.unit.evidence(write), Status: "INPUT_DOMAIN_NOT_ESTABLISHED", Scope: markerDomainScope222}
	partial := map[*ast.Object]markerValue222{params[c.Requirement.Identifier].Obj: {kind: "string", text: ""}}
	for _, stmt := range f.decl.Body.List {
		if stmt.Pos() >= write.Pos() {
			break
		}
		g, ok := stmt.(*ast.IfStmt)
		if !ok || g.Init != nil || g.Else != nil || !returnsSDKError(g.Body, f.unit.imports) {
			continue
		}
		budget := 64
		v := markerEval222(g.Cond, partial, &budget)
		if v.kind == "bool" && v.boolean {
			e := f.unit.evidence(g)
			d.NonemptyGuard = &e
			d.Status = "NONEMPTY_IDENTIFIER_GUARD"
			break
		}
	}
	ids := []string{"", "receipt1"}
	if d.NonemptyGuard != nil {
		ids = []string{"receipt1"}
	}
	for _, id := range ids {
		for _, other := range []string{"", "payload"} {
			inputs := map[string]string{}
			for name := range params {
				inputs[name] = other
			}
			inputs[c.Requirement.Identifier] = id
			if markerAdmitted222(f, params, inputs) {
				d.AdmittedInputs = inputs
				if id == "" {
					d.Status = "EMPTY_IDENTIFIER_ADMITTED_IN_BOUND_MODEL"
				}
				return d
			}
		}
	}
	return d
}

// Evaluate only the already supported declaration, with explicit fresh-read/nil
// outcomes. This interpreter never calls user functions, SDK, shell or a compiler.
func markerAdmitted222(f factFunction, params map[string]*ast.Ident, inputs map[string]string) bool {
	env := map[*ast.Object]markerValue222{}
	for name, id := range params {
		env[id.Obj] = markerValue222{kind: "string", text: inputs[name]}
	}
	state := map[[2]string]string{}
	assign := func(stmt ast.Stmt) bool {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Rhs) != 1 {
			return false
		}
		call, ok := a.Rhs[0].(*ast.CallExpr)
		if !ok || call.Ellipsis.IsValid() {
			return false
		}
		method := sdkCallName(call, f.unit.imports)
		if method != "GetState" && method != "PutState" || len(call.Args) < 2 {
			return false
		}
		budget := 64
		ns, key := markerEval222(call.Args[0], env, &budget), markerEval222(call.Args[1], env, &budget)
		if ns.kind != "string" || key.kind != "string" {
			return false
		}
		values := []markerValue222{}
		if method == "GetState" && len(call.Args) == 2 {
			values = []markerValue222{{kind: "string", text: state[[2]string{ns.text, key.text}]}, {kind: "nil"}}
		}
		if method == "PutState" && len(call.Args) == 3 {
			v := markerEval222(call.Args[2], env, &budget)
			if v.kind != "string" {
				return false
			}
			state[[2]string{ns.text, key.text}] = v.text
			values = []markerValue222{{kind: "nil"}}
		}
		if len(values) != len(a.Lhs) {
			return false
		}
		for i, lhs := range a.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Obj == nil {
				return false
			}
			env[id.Obj] = values[i]
		}
		return true
	}
	for _, stmt := range f.decl.Body.List {
		switch x := stmt.(type) {
		case *ast.AssignStmt:
			if !assign(x) {
				return false
			}
		case *ast.IfStmt:
			if x.Else != nil || !returnsSDKError(x.Body, f.unit.imports) || x.Init != nil && !assign(x.Init) {
				return false
			}
			budget := 64
			v := markerEval222(x.Cond, env, &budget)
			if v.kind != "bool" || v.boolean {
				return false
			}
		case *ast.ReturnStmt:
			if len(x.Results) != 1 {
				return false
			}
			call, ok := x.Results[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Success" {
				return false
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Obj != nil || f.unit.imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				return false
			}
			// A string-to-byte-slice conversion is total within normal completion.
			arg, ok := call.Args[0].(*ast.CallExpr)
			if !ok || len(arg.Args) != 1 {
				return false
			}
			array, ok := arg.Fun.(*ast.ArrayType)
			if !ok || array.Len != nil {
				return false
			}
			typ, ok := array.Elt.(*ast.Ident)
			budget := 64
			return ok && typ.Obj == nil && typ.Name == "byte" && markerEval222(arg.Args[0], env, &budget).kind == "string"
		default:
			return false
		}
	}
	return false
}

// A lower bound greater than zero suffices without enumerating input strings.
// Function calls, aliases and transformations remain unproved, even if plausible.
func markerLength222(e ast.Expr, params map[string]*ast.Ident, id string, guarded bool, budget *int) (int, bool) {
	*budget--
	if *budget < 0 {
		return 0, false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return markerLength222(x.X, params, id, guarded, budget)
	case *ast.BasicLit:
		if v, ok := literalString(x); ok {
			return len(v), true
		}
	case *ast.Ident:
		if params[x.Name] != nil {
			if x.Name == id && guarded {
				return 1, true
			}
			return 0, true
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			a, ok := markerLength222(x.X, params, id, guarded, budget)
			b, bok := markerLength222(x.Y, params, id, guarded, budget)
			return a + b, ok && bok
		}
	}
	return 0, false
}

var markerProhibition222 = regexp.MustCompile(`(?:不要|避免|不得|不应|禁止)(?:再)?(?:写入|写成|写为|使用|采用|写|用)[ \t]*$`)
var markerProseIntent222 = regexp.MustCompile(`(?:写入|写成|写为|改为|使用|采用|用|例如|如|或|、)[ \t` + "`\"“" + `]*$`)

func markerAdviceAsserted222(text string, start, end int) bool {
	if critic, negated := quotedCriticismScope207(text, start, end); critic {
		return negated
	}
	prefix := afterBoundary215(text[:start], "。；;\n，,")
	if loc := markerProhibition222.FindStringIndex(prefix); loc != nil && !criticismNegated215(prefix[:loc[0]]) {
		return false
	}
	return true
}

func checkMarkerAdvice222(s Snapshot, c BusinessCheck, d BusinessDecision) ([]MarkerAdvice222, []string) {
	if !s.sdkPaths222 || !emptyMarkerCause222(c) || d.Disposition == "unresolved" {
		return nil, nil
	}
	index := s.sdkPathIndex222
	if index == nil || index.digest != s.Digest {
		return nil, []string{"REPLAY_MARKER_ADVICE_SOURCE_UNBOUND"}
	}
	var f factFunction
	count := 0
	for _, fn := range index.functions {
		if fn.decl.Name.Name == c.Function {
			f = fn
			count++
		}
	}
	if count != 1 {
		return nil, []string{"REPLAY_MARKER_ADVICE_SOURCE_UNBOUND"}
	}
	domain := markerInputDomain222(s, c, f)
	if domain == nil {
		return nil, []string{"REPLAY_MARKER_ADVICE_SOURCE_UNBOUND"}
	}
	_, params, _ := markerSource222(s, c, f)
	if len(d.Suggestion) > 7200 {
		return nil, []string{"REPLAY_MARKER_ADVICE_LIMIT"}
	}
	aliases := []string{}
	for name, path := range f.unit.imports {
		if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
			aliases = append(aliases, name)
		}
	}
	witnesses := []MarkerAdvice222{}
	checks := []string{}
	add := func(start, end int, expr ast.Expr, target bool) {
		w := MarkerAdvice222{Policy: markerAdvicePolicy226(c), SourceDigest: s.Digest, CheckID: c.ID, SuggestionDigest: Hash([]byte(d.Suggestion)), Start: start, End: end, Quote: d.Suggestion[start:end], Status: "EXPRESSION_NOT_PROVED", Scope: markerDomainScope222}
		if expr != nil {
			var text bytes.Buffer
			if format.Node(&text, token.NewFileSet(), expr) == nil {
				w.Expression = text.String()
			}
		}
		if !target {
			w.Status = "MARKER_TARGET_NOT_BOUND"
		} else if expr != nil {
			budget := 64
			minimum, ok := markerLength222(expr, params, replayIdentifierNameR04(c), domain.NonemptyGuard != nil, &budget)
			if ok && minimum > 0 {
				w.Status = "PROVED_NONEMPTY_IN_BOUND_DOMAIN"
			} else if ok && domain.AdmittedInputs != nil {
				v, yes := markerExpressionValue222(expr, domain.AdmittedInputs, 64)
				if yes && v == "" {
					w.Status = "COUNTEREXAMPLE_EMPTY_MARKER"
					w.Counterexample = domain.AdmittedInputs
					w.MarkerValue = &v
				}
			}
		}
		if w.Status != "PROVED_NONEMPTY_IN_BOUND_DOMAIN" {
			checks = append(checks, "REPLAY_MARKER_ADVICE_"+w.Status)
		}
		witnesses = append(witnesses, w)
	}
	spans := [][2]int{}
	skipUntil := 0
	for _, loc := range proseCallStart217.FindAllStringIndex(d.Suggestion, -1) {
		if loc[0] < skipUntil {
			continue
		}
		end, ok := proseCallEnd217(d.Suggestion, loc[0])
		if !ok {
			continue
		}
		skipUntil = end
		spans = append(spans, [2]int{loc[0], end})
		expr, err := parser.ParseExpr(d.Suggestion[loc[0]:end])
		if err != nil {
			continue
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			continue
		}
		method := ""
		switch x := call.Fun.(type) {
		case *ast.Ident:
			method = x.Name
		case *ast.SelectorExpr:
			method = x.Sel.Name
		}
		if method != "PutState" || len(call.Args) == 0 || !markerAdviceAsserted222(d.Suggestion, loc[0], end) {
			continue
		}
		if role := sourceMarkerReplacement231(s, c, f, call, loc[0], end, d.Suggestion, domain); role != nil {
			witnesses = append(witnesses, MarkerAdvice222{Policy: markerAdvicePolicy226(c), SourceDigest: s.Digest, CheckID: c.ID, SuggestionDigest: Hash([]byte(d.Suggestion)), Start: loc[0], End: end, Quote: d.Suggestion[loc[0]:end], Status: "ORIGINAL_SOURCE_IN_EXPLICIT_REPLACEMENT", Scope: markerReplacementScope231, Replacement231: role})
			continue
		}
		if len(call.Args) != 3 || call.Ellipsis.IsValid() {
			add(loc[0], end, nil, false)
			continue
		}
		ns, nok := literalString(unparen217(call.Args[0]))
		// Exclude a separate business-state write only when its literal namespace
		// and field actually occur in this declaration. An arbitrary literal key
		// or namespace is not proof of the declared marker repair.
		field, fieldLiteral := literalString(unparen217(call.Args[1]))
		otherWrite := false
		if nok && fieldLiteral && sourceWriteCallee217(call.Fun, SourceSDKDependency216{SDKMethod: "PutState", SDKAliases: aliases}) {
			ast.Inspect(f.decl.Body, func(n ast.Node) bool {
				actual, ok := n.(*ast.CallExpr)
				if !ok || sdkCallName(actual, f.unit.imports) != "PutState" || len(actual.Args) != 3 {
					return true
				}
				a, aok := literalString(actual.Args[0])
				b, bok := literalString(actual.Args[1])
				if aok && bok && a == ns && b == field {
					otherWrite = true
				}
				return true
			})
		}
		if otherWrite {
			continue
		}
		id, iok := unparen217(call.Args[1]).(*ast.Ident)
		target := nok && ns == c.Requirement.Namespace && iok && (id.Name == replayIdentifierNameR04(c) || delegatedReplayIdentifierName(c, id.Name)) && sourceWriteCallee217(call.Fun, SourceSDKDependency216{SDKMethod: "PutState", SDKAliases: aliases})
		add(loc[0], end, call.Args[2], target)
	}
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(replayIdentifierNameR04(c)) + `\b`)
	for _, loc := range word.FindAllStringIndex(d.Suggestion, -1) {
		inside := false
		for _, span := range spans {
			if loc[0] >= span[0] && loc[1] <= span[1] {
				inside = true
				break
			}
		}
		if inside || !markerProseIntent222.MatchString(d.Suggestion[:loc[0]]) || !markerAdviceAsserted222(d.Suggestion, loc[0], loc[1]) {
			continue
		}
		if s.businessInputPreservation230 && preservedIdentifierMention230(d.Suggestion, loc[0], loc[1]) {
			continue
		}
		add(loc[0], loc[1], ast.NewIdent(replayIdentifierNameR04(c)), true)
	}
	return witnesses, checks
}

func markerExpressionValue222(e ast.Expr, inputs map[string]string, budget int) (string, bool) {
	if budget <= 0 {
		return "", false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return markerExpressionValue222(x.X, inputs, budget-1)
	case *ast.BasicLit:
		return literalString(x)
	case *ast.Ident:
		v, ok := inputs[x.Name]
		return v, ok
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			a, ok := markerExpressionValue222(x.X, inputs, budget-1)
			b, bok := markerExpressionValue222(x.Y, inputs, budget-1)
			return a + b, ok && bok
		}
	}
	return "", false
}
