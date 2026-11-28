package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const functionContractPolicyR05 = "source-function-and-decimal-contract/1.0"
const functionContractObligationR05 = "HOST contracts bind source signatures and direct syntactic callers only. A helper returning (int64,int64,error) returns an ordinary error; its Response-returning caller may translate it into sdk.Error after checking it. Explicitly name that boundary and preserve all parse/read/write errors and source guards. A decimal countermodel shows canonical formatting may change input text while preserving the parsed value. Distinguish numeric equality from byte-for-byte string identity. These are not target execution, ledger application, commit, whole-program or patch proofs. Correct flagged fields and basis; other prose still needs semantic review."

type DecimalContractR05 struct {
	FactID                string     `json:"source_arithmetic_id"`
	Input                 string     `json:"input_text"`
	Parsed                string     `json:"parsed_decimal_value"`
	Output                string     `json:"formatted_output_text"`
	NumericValuePreserved bool       `json:"numeric_value_preserved"`
	InputTextPreserved    bool       `json:"input_text_preserved"`
	Evidence              []Evidence `json:"source_evidence"`
	Scope                 string     `json:"scope"`
}
type FunctionCallerR05 struct {
	Name string   `json:"caller_function"`
	Call Evidence `json:"direct_syntactic_call"`
}
type FunctionContractR05 struct {
	ID              string              `json:"binding_id"`
	Actor           string              `json:"actor"`
	Policy          string              `json:"policy"`
	SourceDigest    string              `json:"source_digest"`
	Function        string              `json:"function"`
	Results         []string            `json:"source_result_types"`
	Declaration     Evidence            `json:"source_declaration"`
	Callers         []FunctionCallerR05 `json:"syntactic_callers"`
	SDKErrorAliases []string            `json:"sdk_error_constructor_aliases"`
	Decimal         *DecimalContractR05 `json:"source_decimal_countermodel,omitempty"`
	Scope           string              `json:"scope"`
}

func functionContractIndexR05(s Snapshot) *flowIndex211 {
	if !s.functionContractsR05 || !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	x := indexFlows211(s)
	if x == nil || x.names["error"] != 0 || x.names["int64"] != 0 || x.names["int8"] != 0 || x.names["int16"] != 0 || x.names["int32"] != 0 {
		return nil
	}
	return x
}
func resultTypesR05(f factFunction) []string {
	if f.decl.Type.Results == nil {
		return []string{}
	}
	out := []string{}
	for _, field := range f.decl.Type.Results.List {
		t := canonicalMarkerExpr231(field.Type)
		if t == "" {
			return nil
		}
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			out = append(out, t)
		}
	}
	return out
}
func decimalHelperTraceR05(s Snapshot, fn factFunction) *NumericTrace {
	a, _, ok := replayAssignedCallR04(fn.decl.Body.List[0], 2)
	if !ok {
		return nil
	}
	n, nok := replayAssignedIDR04(a, 0)
	err, eok := replayAssignedIDR04(a, 1)
	g, ok := fn.decl.Body.List[1].(*ast.IfStmt)
	if !nok || !eok || !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return nil
	}
	cond, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !sameID211(cond.X, err) || !namedBuiltinR03(cond.Y, "nil") {
		return nil
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 2 || !sameID211(r.Results[1], err) {
		return nil
	}
	zero, ok := literalString(r.Results[0])
	if !ok || zero != "" {
		return nil
	}
	rangeIf, ok := fn.decl.Body.List[2].(*ast.IfStmt)
	if !ok || rangeIf.Init != nil || rangeIf.Else != nil || len(rangeIf.Body.List) != 1 {
		return nil
	}
	rangeReturn, ok := rangeIf.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(rangeReturn.Results) != 2 {
		return nil
	}
	zero, ok = literalString(rangeReturn.Results[0])
	if !ok || zero != "" {
		return nil
	}
	newError, ok := replayCallR04(rangeReturn.Results[1], 1)
	if !ok || !packageCall211(newError, fn.unit, "errors", "New") {
		return nil
	}
	if _, ok = literalString(newError.Args[0]); !ok {
		return nil
	}
	b, ok := rangeIf.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.LOR {
		return nil
	}
	l, lok := b.X.(*ast.BinaryExpr)
	h, hok := b.Y.(*ast.BinaryExpr)
	if !lok || !hok || l.Op != token.LSS || h.Op != token.GTR || !sameID211(l.X, n) || !sameID211(h.X, n) {
		return nil
	}
	lo, lok := numericLiteral(l.Y)
	hi, hok := numericLiteral(h.Y)
	if !lok || !hok || lo > hi {
		return nil
	}
	_, cast, ok := replayAssignedCallR04(fn.decl.Body.List[3], 1)
	if !ok || len(cast.Args) != 1 || !sameID211(cast.Args[0], n) {
		return nil
	}
	t, ok := cast.Fun.(*ast.Ident)
	if !ok || t.Obj != nil {
		return nil
	}
	bits := map[string]int{"int8": 8, "int16": 16, "int32": 32}[t.Name]
	if bits == 0 {
		return nil
	}
	e := fn.unit.evidence(fn.decl)
	if ValidateEvidence(s, e) != nil {
		return nil
	}
	return &NumericTrace{ID: factID(s, "decimal-function-r05", e), Evidence: e, Function: fn.decl.Name.Name, ParseBits: 64, Bits: bits, Min: lo, Max: hi, RangeBeforeNarrow: true}
}
func decimalContractR05(s Snapshot, fn factFunction) *DecimalContractR05 {
	if fn.decl.Recv != nil || fn.decl.Type.TypeParams != nil || fn.decl.Body == nil || len(fn.decl.Body.List) != 5 || strings.Join(resultTypesR05(fn), ",") != "string,error" {
		return nil
	}
	params, order, ok := stringParams227(fn)
	if !ok || len(order) != 1 {
		return nil
	}
	_, parse, ok := replayAssignedCallR04(fn.decl.Body.List[0], 2)
	if !ok || !packageCall211(parse, fn.unit, "strconv", "ParseInt") || len(parse.Args) != 3 || !sameID211(parse.Args[0], params[order[0]]) || canonicalMarkerExpr231(parse.Args[1]) != "10" || canonicalMarkerExpr231(parse.Args[2]) != "64" {
		return nil
	}
	conversion, _, ok := replayAssignedCallR04(fn.decl.Body.List[3], 1)
	if !ok {
		return nil
	}
	narrow, ok := replayAssignedIDR04(conversion, 0)
	if !ok {
		return nil
	}
	ret, ok := fn.decl.Body.List[4].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !namedBuiltinR03(ret.Results[1], "nil") {
		return nil
	}
	format, ok := replayCallR04(ret.Results[0], 2)
	if !ok || !packageCall211(format, fn.unit, "strconv", "FormatInt") || canonicalMarkerExpr231(format.Args[1]) != "10" {
		return nil
	}
	wide, ok := replayCallR04(format.Args[0], 1)
	if !ok || !namedBuiltinR03(wide.Fun, "int64") || !sameID211(wide.Args[0], narrow) {
		return nil
	}
	trace := decimalHelperTraceR05(s, fn)
	if trace == nil {
		return nil
	}
	for _, n := range []NumericTrace{*trace} {
		if n.Function != fn.decl.Name.Name || n.ParseBits != 64 || !n.RangeBeforeNarrow || string(JSON(n.Evidence)) != string(JSON(fn.unit.evidence(fn.decl))) || n.ID != factID(s, "decimal-function-r05", n.Evidence) || ValidateEvidence(s, n.Evidence) != nil || n.Bits != 8 && n.Bits != 16 && n.Bits != 32 {
			continue
		}
		lo, hi := -(int64(1) << uint(n.Bits-1)), (int64(1)<<uint(n.Bits-1))-1
		if n.Min < lo || n.Max > hi || n.Min > n.Max {
			continue
		}
		v := n.Min
		if v <= 0 && n.Max >= 0 {
			v = 0
		}
		canonical := strconv.FormatInt(v, 10)
		input := "+000" + canonical
		if v < 0 {
			input = "-000" + strings.TrimPrefix(canonical, "-")
		}
		c := n.evaluate(input)
		if !c.Parsed || !c.Passes || c.Converted != canonical || input == canonical {
			continue
		}
		return &DecimalContractR05{FactID: n.ID, Input: input, Parsed: canonical, Output: c.Converted, NumericValuePreserved: true, InputTextPreserved: false,
			Evidence: []Evidence{n.Evidence, fn.unit.evidence(parse), fn.unit.evidence(fn.decl.Body.List[2]), fn.unit.evidence(fn.decl.Body.List[3]), fn.unit.evidence(format)},
			Scope:    "Closed five-statement source shape and signed-integer interval certificate. ParseInt/FormatInt are standard-library syntax; the countermodel is host arithmetic, not target execution. Normal completion is assumed. No external reachability, SDK write, commit/rollback, full code or patch approval."}
	}
	return nil
}
func functionContractFromR05(s Snapshot, x *flowIndex211, fn factFunction) *FunctionContractR05 {
	if fn.decl.Recv != nil || fn.decl.Type.TypeParams != nil || fn.decl.Body == nil || len(x.functions[fn.decl.Name.Name]) != 1 {
		return nil
	}
	results := resultTypesR05(fn)
	decimal := decimalContractR05(s, fn)
	if strings.Join(results, ",") != "int64,int64,error" && decimal == nil {
		return nil
	}
	w := &FunctionContractR05{Actor: "HOST_FUNCTION_CONTRACT_VERIFIER", Policy: functionContractPolicyR05, SourceDigest: s.Digest, Function: fn.decl.Name.Name, Results: results, Declaration: fn.unit.evidence(fn.decl), Callers: []FunctionCallerR05{}, SDKErrorAliases: []string{}, Decimal: decimal,
		Scope: "Unique ordinary supplied-source signature and direct syntactic call sites. Call sites do not prove reachability, conditions, error propagation or normal completion. Decimal countermodels have their own narrower scope. No source/SDK/chain execution, credentials, whole-prose or tested-patch approval."}
	aliases := map[string]bool{}
	for _, other := range x.allFunctions {
		for alias, path := range other.unit.imports {
			if path == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
				aliases[alias] = true
			}
		}
		if other.decl == fn.decl || sourceDirectoryR04(other.unit.file.Path) != sourceDirectoryR04(fn.unit.file.Path) {
			continue
		}
		ast.Inspect(other.decl.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if ok && id.Name == fn.decl.Name.Name && (id.Obj == nil || id.Obj.Kind == ast.Fun) && !call.Ellipsis.IsValid() {
				w.Callers = append(w.Callers, FunctionCallerR05{other.decl.Name.Name, other.unit.evidence(call)})
			}
			return true
		})
	}
	for a := range aliases {
		w.SDKErrorAliases = append(w.SDKErrorAliases, a)
	}
	sort.Strings(w.SDKErrorAliases)
	sort.Slice(w.Callers, func(i, j int) bool {
		a, b := w.Callers[i].Call, w.Callers[j].Call
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Start < b.Start
	})
	if len(w.Callers) > 16 || ValidateEvidence(s, w.Declaration) != nil {
		return nil
	}
	for _, c := range w.Callers {
		if ValidateEvidence(s, c.Call) != nil {
			return nil
		}
	}
	w.ID = "fc_" + Hash(JSON(w))[:32]
	return w
}
func functionContractForFindingR05(s Snapshot, f Finding) *FunctionContractR05 {
	if f.Category != "CM-G05" || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	x := functionContractIndexR05(s)
	if x == nil {
		return nil
	}
	var found *FunctionContractR05
	for _, fn := range x.ordered {
		if !factOverlaps(fn.unit.evidence(fn.decl), f.Evidence) {
			continue
		}
		w := functionContractFromR05(s, x, fn)
		if w == nil {
			continue
		}
		if found != nil {
			return nil
		}
		found = w
	}
	return found
}
func functionContractInputsR05(s Snapshot) []FunctionContractR05 {
	x := functionContractIndexR05(s)
	if x == nil {
		return nil
	}
	out := []FunctionContractR05{}
	for _, fn := range x.ordered {
		if w := functionContractFromR05(s, x, fn); w != nil {
			out = append(out, *w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var decimalTextIdentityR05 = regexp.MustCompile(`(?:返回|输出)[^。；;\n，,]{0,60}(?:字符串|文本)[^。；;\n，,]{0,24}(?:与|和)(?:原始)?输入(?:字符串|文本)?[ \t]*(?:完全)?(?:一致|相同)`)

func decimalIdentityAssertedR05(s Snapshot, text string, a, b int) bool {
	if !runtimeTextAssertedForSource215(s, text, a, b) || negativeCodeExample190(text, a, b) || quotedNonAdvice193(text, a, b) {
		return false
	}
	before := afterBoundary215(text[:a], "。；;\n")
	neg := regexp.MustCompile(`(?:不能|不得|不应|不要)(?:声称|认为|断言|说|保证)?[ \t]*$`).FindStringIndex(before)
	if neg != nil && !criticismNegated215(before[:neg[0]]) {
		return false
	}
	for _, pair := range [][2]string{{"‘", "’"}, {"“", "”"}, {"\"", "\""}} {
		if !strings.HasSuffix(text[:a], pair[0]) || !strings.HasPrefix(text[b:], pair[1]) {
			continue
		}
		intro := strings.TrimSuffix(before, pair[0])
		after := text[b+len(pair[1]):]
		if regexp.MustCompile(`(?:旧|原)(?:说明|结论|回复|说法)[ \t]*$`).MatchString(intro) && regexp.MustCompile(`^[ \t]*(?:是错误的|不成立|不能作为|不能证明)`).MatchString(after) {
			return false
		}
	}
	return true
}

// This recognizes one explicit caller clause, not arbitrary prose correctness.
// The fresh response used "submit 已检查 ... 并转为 chain.Error" without 由/在.
// An occurrence can use that grammar only when the supplied source also binds
// this caller's immediate helper-error rejection to the real SDK constructor.
// No target execution, reachability or ledger/patch outcome follows from it.
func callerErrorSourceBoundaryR09(s Snapshot, w *FunctionContractR05, caller FunctionCallerR05, alias string) bool {
	x := functionContractIndexR05(s)
	if x == nil {
		return false
	}
	fn, ok := uniqueFunctionR06(x, caller.Name)
	if !ok || !responseResultR06(fn) || fn.unit.imports[alias] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
		return false
	}
	for i, statement := range fn.decl.Body.List {
		assignment, call, ok := replayAssignedCallR04(statement, 3)
		if !ok || i+1 >= len(fn.decl.Body.List) || string(JSON(fn.unit.evidence(call))) != string(JSON(caller.Call)) {
			continue
		}
		name, ok := bareCallNameR06(call)
		if !ok || name != w.Function {
			continue
		}
		err, ok := replayAssignedIDR04(assignment, 2)
		guard, guarded := fn.decl.Body.List[i+1].(*ast.IfStmt)
		if ok && guarded && guard.Init == nil && replayErrorGuardR04(guard, fn.unit, err) {
			return true
		}
	}
	return false
}

var callerClauseNonaffirmativeR09 = regexp.MustCompile(`未|不|没有|忽略|跳过|无需|无须|勿|若|如果|假如|假设|例如|示例|旧建议|原建议|撤销`)

func callerErrorClauseR09(s Snapshot, w *FunctionContractR05, text string, constructor int, alias string) bool {
	// Commas and strong sentence boundaries prevent an earlier caller mention
	// from authorizing a later helper-local constructor in a different clause.
	clause := afterBoundary215(text[:constructor], "。；;\n，,")
	if len(clause) > 640 || callerClauseNonaffirmativeR09.MatchString(clause) || strings.ContainsAny(clause, "\"'‘’“”「」`") {
		return false
	}
	// One earlier constructor in this same finite clause cannot authorize the
	// next constructor. More complex coordination stays unresolved rather than
	// borrowing the first caller's subject for a later helper-local return.
	for _, sourceAlias := range w.SDKErrorAliases {
		if strings.Contains(clause, sourceAlias+".Error") {
			return false
		}
	}
	// Finite subject/predicate/object grammar: no arbitrary prose between a
	// check and constructor. In particular "检查 ... 后要求在 helper 中返回"
	// changes the subject and cannot borrow the caller's source error guard.
	object := `(?:(?:` + regexp.QuoteMeta(w.Function) + `\b[ \t]*(?:返回的?|的)?[ \t]*)?(?:err\b|error\b|错误))`
	check := `(?:检查|处理|校验)(?:了)?`
	link := `[ \t]*(?:(?:后|并|并且|再|然后|随后)[ \t]*)?`
	prefix := `^[ \t]*(?:(?:已|已经|继续|保留|保持|现有|原有|的|负责|应|需|须|将|会)[ \t]*)*`
	action := regexp.MustCompile(prefix + `(?:` + check + `[ \t]*(?:` + object + `)?` + link + `|` + object + `[ \t]*` + check + link + `)?(?:返回|构造|转换为|转换成|转成|转为)[ \t]*$`)
	for _, caller := range w.Callers {
		name := regexp.MustCompile(`^[ \t]*(?:由|在)?[ \t]*` + regexp.QuoteMeta(caller.Name) + `\b`)
		for _, location := range name.FindAllStringIndex(clause, 16) {
			if action.MatchString(clause[location[1]:]) && callerErrorSourceBoundaryR09(s, w, caller, alias) {
				return true
			}
		}
	}
	return false
}

func functionContractFailuresR05(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	w := functionContractForFindingR05(s, f)
	if w == nil {
		return nil
	}
	out := []RepairFieldFailure{}
	if w.Decimal != nil {
		for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
			if len(field.text) > 8192 {
				continue
			}
			for _, m := range decimalTextIdentityR05.FindAllStringIndex(field.text, 16) {
				if !decimalIdentityAssertedR05(s, field.text, m[0], m[1]) {
					continue
				}
				out = append(out, RepairFieldFailure{field.name, "CANONICAL_DECIMAL_TEXT_IDENTITY_CONTRADICTED_R05", field.text})
				break
			}
		}
	}
	if strings.Join(w.Results, ",") == "int64,int64,error" && len(f.Suggestion) <= 8192 {
		intro := regexp.MustCompile(`(?:在|修改|将)[^。；;\n]{0,24}\b` + regexp.QuoteMeta(w.Function) + `\b`)
		for _, alias := range w.SDKErrorAliases {
			constructor := regexp.MustCompile(`\b` + regexp.QuoteMeta(alias) + `\.Error[ \t]*(?:\(|响应|而|，|,|；|;|。|$)`)
			for _, m := range constructor.FindAllStringIndex(f.Suggestion, 16) {
				prefix := f.Suggestion[:m[0]]
				if len(prefix) > 1400 {
					prefix = prefix[len(prefix)-1400:]
				}
				start := intro.FindAllStringIndex(prefix, 16)
				if len(start) == 0 {
					continue
				}
				a := start[len(start)-1][0]
				prohibited := regexp.MustCompile(`(?:不要|不得|不应|不能|禁止)[ \t]*$`).FindStringIndex(prefix[:a])
				if prohibited != nil && !criticismNegated215(prefix[:prohibited[0]]) {
					continue
				}
				if !strings.Contains(prefix[a:], "返回") || !runtimeTextAssertedForSource215(s, f.Suggestion, m[0], m[1]) || negativeCodeExample190(f.Suggestion, m[0], m[1]) || quotedNonAdvice193(f.Suggestion, m[0], m[1]) {
					continue
				}
				if !callerErrorClauseR09(s, w, f.Suggestion, m[0], alias) {
					out = append(out, RepairFieldFailure{"suggestion", "HELPER_SDK_RESPONSE_RETURN_CONTEXT_UNRESOLVED_R05", f.Suggestion})
					return out
				}
			}
		}
	}
	return out
}
