package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SourceFacts describe narrow syntax/arithmetic, never execution or exploit labels.
// No uploaded code is compiled, imported or evaluated. Unsupported shapes yield
// no arithmetic proof. A passed local guard is not a successful ledger write.
type SourceFacts struct {
	PolicyVersion   string            `json:"policy_version"`
	Scope           string            `json:"scope"`
	Numeric         []NumericTrace    `json:"numeric"`
	Orders          []AssignmentOrder `json:"assignment_orders"`
	CheckedWrites   []Evidence        `json:"checked_state_writes"`
	UncheckedWrites []Evidence        `json:"unproved_state_writes"`
	Transfers       []TransferTrace   `json:"transfers,omitempty"`
}
type NumericTrace struct {
	ID                string        `json:"fact_id"`
	Evidence          Evidence      `json:"evidence"`
	Function          string        `json:"function"`
	ParseBits         int           `json:"parse_bits"`
	Bits              int           `json:"narrow_signed_bits"`
	Min               int64         `json:"min"`
	Max               int64         `json:"max"`
	RangeBeforeNarrow bool          `json:"range_before_narrow"`
	Cases             []NumericCase `json:"source_arithmetic_cases"`
}
type NumericCase struct {
	Input     string `json:"input"`
	Parsed    bool   `json:"parse_succeeds"`
	Converted string `json:"converted,omitempty"`
	Passes    bool   `json:"passes_parse_and_range_guards"`
}
type AssignmentOrder struct {
	ID                   string   `json:"fact_id"`
	Evidence             Evidence `json:"evidence"`
	Symbol               string   `json:"package_variable"`
	Function             string   `json:"function"`
	AssignmentBeforeCall bool     `json:"assignment_before_state_call"`
}
type factUnit struct {
	file    File
	tree    *ast.File
	fs      *token.FileSet
	imports map[string]string
}
type factFunction struct {
	unit *factUnit
	decl *ast.FuncDecl
}

func factImports(tree *ast.File) map[string]string {
	out := map[string]string{}
	for _, im := range tree.Imports {
		p := strings.Trim(im.Path.Value, "\"")
		n := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			n = im.Name.Name
		}
		out[n] = p
	}
	return out
}
func (u *factUnit) evidence(n ast.Node) Evidence {
	a, b := u.fs.Position(n.Pos()).Offset, u.fs.Position(n.End()).Offset
	return Evidence{u.file.Path, a, b, u.fs.Position(n.Pos()).Line, u.fs.Position(n.End()).Line, string(u.file.Data[a:b])}
}
func sdkCallName(call *ast.CallExpr, imports map[string]string) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	inst, ok := sel.X.(*ast.SelectorExpr)
	if !ok || inst.Sel.Name != "Instance" {
		return ""
	}
	pkg, ok := inst.X.(*ast.Ident)
	if !ok || pkg.Obj != nil || imports[pkg.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
		return ""
	}
	return sel.Sel.Name
}
func stateWriteName(n string) bool {
	return strings.HasPrefix(n, "PutState") || strings.HasPrefix(n, "DelState")
}
func errorReject(stmt ast.Stmt, errID *ast.Ident, imports map[string]string) bool {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Else != nil || len(g.Body.List) != 1 {
		return false
	}
	b, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ {
		return false
	}
	x, ok := b.X.(*ast.Ident)
	nilID, nok := b.Y.(*ast.Ident)
	if !ok || !nok || x.Obj != errID.Obj || x.Name != errID.Name || nilID.Name != "nil" || nilID.Obj != nil {
		return false
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Error" {
		return false
	}
	p, ok := sel.X.(*ast.Ident)
	return ok && p.Obj == nil && imports[p.Name] == "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
}
func numericLiteral(e ast.Expr) (int64, bool) {
	if n, ok := e.(*ast.BasicLit); ok && n.Kind == token.INT {
		v, err := strconv.ParseInt(n.Value, 0, 64)
		return v, err == nil
	}
	if n, ok := e.(*ast.UnaryExpr); ok && n.Op == token.SUB {
		v, yes := numericLiteral(n.X)
		return -v, yes && v >= 0
	}
	return 0, false
}
func rangeGuard(stmt ast.Stmt, id *ast.Ident, imports map[string]string) (int64, int64, bool) {
	g, ok := stmt.(*ast.IfStmt)
	if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
		return 0, 0, false
	}
	r, ok := g.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) != 1 {
		return 0, 0, false
	}
	c, ok := r.Results[0].(*ast.CallExpr)
	if !ok {
		return 0, 0, false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Error" {
		return 0, 0, false
	}
	p, ok := sel.X.(*ast.Ident)
	if !ok || p.Obj != nil || imports[p.Name] != "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk" {
		return 0, 0, false
	}
	b, ok := g.Cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.LOR {
		return 0, 0, false
	}
	a, ok := b.X.(*ast.BinaryExpr)
	if !ok || a.Op != token.LSS {
		return 0, 0, false
	}
	z, ok := b.Y.(*ast.BinaryExpr)
	if !ok || z.Op != token.GTR {
		return 0, 0, false
	}
	x, ok := a.X.(*ast.Ident)
	y, yok := z.X.(*ast.Ident)
	if !ok || !yok || x.Obj != id.Obj || y.Obj != id.Obj || x.Name != id.Name || y.Name != id.Name {
		return 0, 0, false
	}
	lo, lok := numericLiteral(a.Y)
	hi, hok := numericLiteral(z.Y)
	return lo, hi, lok && hok && lo <= hi
}
func parseWidth(call *ast.CallExpr, u *factUnit, functions map[string][]factFunction) int {
	if id, ok := call.Fun.(*ast.Ident); ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
		fs := functions[id.Name]
		if len(fs) != 1 || fs[0].decl.Body == nil || len(fs[0].decl.Body.List) != 1 {
			return 0
		}
		r, ok := fs[0].decl.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(r.Results) != 1 {
			return 0
		}
		inner, ok := r.Results[0].(*ast.CallExpr)
		if !ok {
			return 0
		}
		// Do not recursively evaluate arbitrary helpers or accept transformed inputs.
		if len(call.Args) != 1 || len(inner.Args) != 3 {
			return 0
		}
		arg, ok := inner.Args[0].(*ast.Ident)
		params := fs[0].decl.Type.Params.List
		if !ok || len(params) != 1 || len(params[0].Names) != 1 || arg.Obj != params[0].Names[0].Obj {
			return 0
		}
		call, u = inner, fs[0].unit
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ParseInt" || len(call.Args) != 3 {
		return 0
	}
	p, ok := sel.X.(*ast.Ident)
	if !ok || p.Obj != nil || u.imports[p.Name] != "strconv" {
		return 0
	}
	base, bok := numericLiteral(call.Args[1])
	bits, kok := numericLiteral(call.Args[2])
	if !bok || !kok || base != 10 || (bits != 8 && bits != 16 && bits != 32 && bits != 64) {
		return 0
	}
	return int(bits)
}
func numericTrace(u *factUnit, f *ast.FuncDecl, functions map[string][]factFunction) *NumericTrace {
	return numericTraceWithGuard232(u, f, functions, rangeGuard)
}

func numericTraceWithGuard232(u *factUnit, f *ast.FuncDecl, functions map[string][]factFunction, guard func(ast.Stmt, *ast.Ident, map[string]string) (int64, int64, bool)) *NumericTrace {
	if len(f.Body.List) < 5 {
		return nil
	}
	a, ok := f.Body.List[0].(*ast.AssignStmt)
	if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
		return nil
	}
	n, ok := a.Lhs[0].(*ast.Ident)
	errID, eok := a.Lhs[1].(*ast.Ident)
	call, cok := a.Rhs[0].(*ast.CallExpr)
	if !ok || !eok || !cok || n.Name == "_" || errID.Name == "_" || !errorReject(f.Body.List[1], errID, u.imports) {
		return nil
	}
	width := parseWidth(call, u, functions)
	if width == 0 {
		return nil
	}
	for _, layout := range []struct {
		conv, guard int
		before      bool
	}{{2, 3, false}, {3, 2, true}} {
		conv, yes := f.Body.List[layout.conv].(*ast.AssignStmt)
		if !yes || conv.Tok != token.DEFINE || len(conv.Lhs) != 1 || len(conv.Rhs) != 1 {
			continue
		}
		v, vok := conv.Lhs[0].(*ast.Ident)
		c, cok := conv.Rhs[0].(*ast.CallExpr)
		if !vok || !cok || len(c.Args) != 1 {
			continue
		}
		typeID, tok := c.Fun.(*ast.Ident)
		input, iok := c.Args[0].(*ast.Ident)
		if !tok || !iok || typeID.Obj != nil || input.Obj != n.Obj || input.Name != n.Name {
			continue
		}
		bits := map[string]int{"int8": 8, "int16": 16, "int32": 32}[typeID.Name]
		if bits == 0 || bits >= width {
			continue
		}
		guardID := v
		if layout.before {
			guardID = n
		}
		lo, hi, gok := guard(f.Body.List[layout.guard], guardID, u.imports)
		if !gok {
			continue
		}
		trace := &NumericTrace{Evidence: u.evidence(f), Function: f.Name.Name, ParseBits: width, Bits: bits, Min: lo, Max: hi, RangeBeforeNarrow: layout.before}
		inputs := map[string]bool{}
		add := func(v *big.Int) { inputs[v.String()] = true }
		mod := new(big.Int).Lsh(big.NewInt(1), uint(bits))
		half := new(big.Int).Rsh(new(big.Int).Set(mod), 1)
		for _, v := range []int64{lo, hi, 0} {
			base := big.NewInt(v)
			add(base)
			add(new(big.Int).Sub(base, big.NewInt(1)))
			add(new(big.Int).Add(base, big.NewInt(1)))
			add(new(big.Int).Add(base, mod))
			add(new(big.Int).Sub(base, mod))
			add(new(big.Int).Add(new(big.Int).Add(base, mod), half))
			add(new(big.Int).Sub(base, half))
		}
		limit := new(big.Int).Lsh(big.NewInt(1), uint(width-1))
		add(limit)
		add(new(big.Int).Sub(new(big.Int).Neg(limit), big.NewInt(1)))
		ordered := []string{}
		for in := range inputs {
			ordered = append(ordered, in)
		}
		sort.Strings(ordered)
		for _, in := range ordered {
			trace.Cases = append(trace.Cases, trace.evaluate(in))
		}
		return trace
	}
	return nil
}
func (n NumericTrace) evaluate(input string) NumericCase {
	r := NumericCase{Input: input}
	v, e := strconv.ParseInt(input, 10, n.ParseBits)
	if e != nil {
		return r
	}
	r.Parsed = true
	var converted int64
	switch n.Bits {
	case 8:
		converted = int64(int8(v))
	case 16:
		converted = int64(int16(v))
	case 32:
		converted = int64(int32(v))
	default:
		return r
	}
	r.Converted = strconv.FormatInt(converted, 10)
	tested := converted
	if n.RangeBeforeNarrow {
		tested = v
	}
	r.Passes = tested >= n.Min && tested <= n.Max
	return r
}

func buildSourceFacts(s Snapshot) *SourceFacts {
	out := &SourceFacts{PolicyVersion: SourceFactsVersion, Scope: "READ_ONLY_SOURCE_SYNTAX_AND_SIGNED_INTEGER_ARITHMETIC; passes_guards does not prove reachability, write success or exploitation", Numeric: []NumericTrace{}, Orders: []AssignmentOrder{}, CheckedWrites: []Evidence{}, UncheckedWrites: []Evidence{}}
	out.Transfers = buildTransferTraces(s)
	units := []*factUnit{}
	functions := map[string][]factFunction{}
	globals := map[string]int{}
	for _, file := range s.Manifest.Files {
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		fs := token.NewFileSet()
		tree, e := parser.ParseFile(fs, file.Path, file.Data, 0)
		if e != nil {
			continue
		}
		u := &factUnit{file, tree, fs, factImports(tree)}
		units = append(units, u)
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Body != nil {
				functions[f.Name.Name] = append(functions[f.Name.Name], factFunction{u, f})
			}
		}
		for name, obj := range tree.Scope.Objects {
			if obj.Kind == ast.Var {
				globals[name]++
			}
		}
	}
	helpers := stateWriteHelperNames(s)
	for _, u := range units {
		for _, d := range u.tree.Decls {
			f, ok := d.(*ast.FuncDecl)
			if !ok || f.Body == nil || f.Recv != nil {
				continue
			}
			expanded := false
			guard := rangeGuard
			if s.numericGuardForms232 {
				guard = func(stmt ast.Stmt, id *ast.Ident, imports map[string]string) (int64, int64, bool) {
					if lo, hi, ok := rangeGuard(stmt, id, imports); ok {
						return lo, hi, true
					}
					lo, hi, ok := rangeGuard232(stmt, id, imports)
					expanded = expanded || ok
					return lo, hi, ok
				}
			}
			if trace := numericTraceWithGuard232(u, f, functions, guard); trace != nil {
				if expanded && out.PolicyVersion != "source-facts/1.6.0" {
					out.PolicyVersion = "source-facts/1.6.0"
					out.Scope += "; equivalent pure two-clause range rejection forms normalized; arithmetic scope unchanged"
				}
				trace.ID = factID(s, "numeric", trace.Evidence)
				out.Numeric = append(out.Numeric, *trace)
			}
			assignments := map[string]int{}
			assignmentCounts := map[string]int{}
			writeAt := -1
			proved := map[*ast.CallExpr]bool{}
			for i, stmt := range f.Body.List {
				if a, yes := stmt.(*ast.AssignStmt); yes && a.Tok == token.ASSIGN {
					for _, lhs := range a.Lhs {
						if id, yes := lhs.(*ast.Ident); yes && globals[id.Name] == 1 && ((id.Obj != nil && id.Obj == u.tree.Scope.Objects[id.Name]) || (id.Obj == nil && u.tree.Scope.Objects[id.Name] == nil)) {
							assignments[id.Name] = i
							assignmentCounts[id.Name]++
						}
					}
				}
				var a *ast.AssignStmt
				var next ast.Stmt
				if g, yes := stmt.(*ast.IfStmt); yes {
					a, _ = g.Init.(*ast.AssignStmt)
					next = stmt
				} else {
					a, _ = stmt.(*ast.AssignStmt)
					if i+1 < len(f.Body.List) {
						next = f.Body.List[i+1]
					}
				}
				if a != nil && len(a.Lhs) == 1 && len(a.Rhs) == 1 && next != nil {
					if errID, yes := a.Lhs[0].(*ast.Ident); yes && errID.Name != "_" {
						if c, yes := a.Rhs[0].(*ast.CallExpr); yes && stateWriteName(sdkCallName(c, u.imports)) && errorReject(next, errID, u.imports) {
							proved[c] = true
						}
					}
				}
				ast.Inspect(stmt, func(n ast.Node) bool {
					if _, yes := n.(*ast.FuncLit); yes {
						return false
					}
					c, yes := n.(*ast.CallExpr)
					if !yes {
						return true
					}
					if id, yes := c.Fun.(*ast.Ident); yes && (id.Obj == nil || id.Obj.Kind == ast.Fun) && helpers[id.Name] && writeAt < 0 {
						writeAt = i
					}
					if stateWriteName(sdkCallName(c, u.imports)) {
						if writeAt < 0 {
							writeAt = i
						}
						if proved[c] {
							out.CheckedWrites = append(out.CheckedWrites, u.evidence(c))
						} else {
							out.UncheckedWrites = append(out.UncheckedWrites, u.evidence(c))
						}
					}
					return true
				})
			}
			if writeAt >= 0 {
				names := []string{}
				for name := range assignments {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					if assignmentCounts[name] != 1 {
						continue
					}
					at := assignments[name]
					if at != writeAt {
						e := u.evidence(f)
						out.Orders = append(out.Orders, AssignmentOrder{ID: factID(s, "order:"+name, e), Evidence: e, Symbol: name, Function: f.Name.Name, AssignmentBeforeCall: at < writeAt})
					}
				}
			}
		}
	}
	return out
}
func factsFor(s Snapshot) *SourceFacts {
	if s.qualityFacts != nil {
		return s.qualityFacts
	}
	return buildSourceFacts(s)
}

var numericMapping = regexp.MustCompile(`(?:int(?:8|16|32)\(\s*)?([+-]?[0-9]{1,24})(?:\s*\))?\s*(?:回绕(?:为|成)|截断(?:为|成)|转换(?:为|成)|→|->|=)\s*([+-]?[0-9]{1,24})`)
var exampleList = regexp.MustCompile(`(?:例如|比如|如)[（(]?\s*([+-]?[0-9]{1,24}(?:\s*[、，,]\s*[+-]?[0-9]{1,24})*)`)
var listedInteger = regexp.MustCompile(`[+-]?[0-9]{1,24}`)
var afterWrite = regexp.MustCompile(`(?:写入|写账)(?:完成|成功)?后.{0,8}(?:更新|赋值)`)
var beforeWrite = regexp.MustCompile(`(?:写入|写账)前.{0,8}(?:更新|赋值)`)
var pluralRejection = regexp.MustCompile(`均(?:未通过|不通过|被(?:范围校验|(?:范围)?守卫|检查)?拒绝)`)
var explicitRejection = regexp.MustCompile(`不通过|未通过|不能通过|被(?:范围校验|(?:范围)?守卫|检查)?拒绝`)

func factualChecks(s Snapshot, f Finding) []string {
	facts := factsFor(s)
	out := []string{}
	text := f.Reason + "\n" + f.Preconditions
	for _, o := range facts.Orders {
		if f.Evidence.File != o.Evidence.File || f.Evidence.Start >= o.Evidence.End || o.Evidence.Start >= f.Evidence.End || !strings.Contains(text, o.Symbol) {
			continue
		}
		if (o.AssignmentBeforeCall && afterWrite.MatchString(text)) || (!o.AssignmentBeforeCall && beforeWrite.MatchString(text)) {
			out = append(out, "PACKAGE_ASSIGNMENT_ORDER_CONTRADICTS_SOURCE:"+o.Symbol)
		}
	}
	for _, n := range facts.Numeric {
		if f.Category != "CM-G05" || f.Evidence.File != n.Evidence.File || f.Evidence.Start >= n.Evidence.End || n.Evidence.Start >= f.Evidence.End {
			continue
		}
		for _, field := range []string{f.Reason, f.Preconditions, f.Suggestion} {
			for _, loc := range numericMapping.FindAllStringIndex(field, -1) {
				if !s.legacyHostValidation && numericWidthMention(n, field, loc) {
					continue
				}
				input, converted, claim := numericMappingInput(s, n, field, loc)
				if !claim {
					continue
				}
				r := n.evaluate(input)
				if !r.Parsed || r.Converted != converted {
					out = append(out, "NUMERIC_MAPPING_CONTRADICTS_SOURCE:"+input+"->"+converted)
				}
			}
			for _, sentence := range strings.FieldsFunc(field, func(r rune) bool { return r == '。' || r == '；' || r == '\n' }) {
				if !strings.Contains(sentence, "通过") && !strings.Contains(sentence, "绕过") && (s.legacyHostValidation || !machineGuardFlag.MatchString(sentence)) {
					continue
				}
				// A plural rejection describes the listed conversions as rejected,
				// not as bypasses. Verify that assertion rather than dropping negation.
				pluralRejected := pluralRejection.MatchString(sentence)
				if pluralRejected {
					for _, loc := range numericMapping.FindAllStringIndex(sentence, -1) {
						if !s.legacyHostValidation && numericWidthMention(n, sentence, loc) {
							continue
						}
						input, _, claim := numericMappingInput(s, n, sentence, loc)
						if claim && n.evaluate(input).Passes {
							out = append(out, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:"+input)
						}
					}
				}
				for _, m := range exampleList.FindAllStringSubmatchIndex(sentence, -1) {
					listRejected := pluralRejected
					if contentPolarityEnabled205(s) {
						listRejected = listRejected || directRejectedExampleList205(sentence, m)
					}
					if s.rejectedExampleScope223 && contentPolarityEnabled205(s) {
						listRejected = listRejected || closedRejectedExampleList223(sentence, m)
					}
					if s.rejectedMappingScope243 && contentPolarityEnabled205(s) && hasRejectedMappingFlag243(sentence) {
						mappedRejected, mappingChecks := closedRejectedMappingScope243(n, sentence, m)
						listRejected = listRejected || mappedRejected
						out = append(out, mappingChecks...)
					}
					if !s.legacyHostValidation && !s.legacyLanguageValidation {
						listRejected = listRejected || rejectedExampleListConfigured(sentence, m, s.legacyReviewBounds)
					}
					if !s.legacySemanticBounds && !s.legacyReviewBounds && !s.legacyLanguageValidation && !s.legacyHostValidation {
						listRejected = listRejected || scopedRangeRejection.MatchString(sentence[m[1]:])
					}
					list := sentence[m[2]:m[3]]
					for _, pos := range listedInteger.FindAllStringIndex(list, -1) {
						in := list[pos[0]:pos[1]]
						r := n.evaluate(in)
						at := m[2] + pos[0]
						if s.legacyHostValidation {
							at = strings.Index(sentence, in)
						}
						suffix := sentence[at:]
						if end := strings.IndexAny(suffix, "，、;；"); end >= 0 {
							suffix = suffix[:end]
						}
						machineRejected := false
						if !s.legacyHostValidation {
							var machineChecks []string
							machineRejected, machineChecks = numericMachineRejection(n, in, suffix)
							out = append(out, machineChecks...)
							if machineRejected && machineAffirmativeBypass.MatchString(sentence[at:]) {
								out = append(out, "NUMERIC_REJECTION_AND_BYPASS_CONTRADICT:"+in)
							}
						}
						if !r.Passes {
							// A rejected conversion example can be discussed explicitly as rejected.
							if !listRejected && !explicitRejection.MatchString(suffix) && !machineRejected {
								out = append(out, "NUMERIC_TRIGGER_EXAMPLE_REJECTED:"+in)
							}
						}
						if listRejected && r.Passes {
							out = append(out, "NUMERIC_REJECTION_CLAIM_CONTRADICTS_SOURCE:"+in)
						}
						if r.Parsed && r.Passes && strings.Contains(sentence, "绕过") && !listRejected {
							v, _ := strconv.ParseInt(in, 10, n.ParseBits)
							if v >= n.Min && v <= n.Max {
								out = append(out, "NUMERIC_BYPASS_EXAMPLE_WITHIN_ORIGINAL_RANGE:"+in)
							}
						}
					}
				}
			}
			if n.ParseBits == 64 && strings.Contains(field, "超出 int64 范围") && (strings.Contains(field, "被回绕") || strings.Contains(field, "绕过")) && !strings.Contains(field, "解析失败") {
				out = append(out, "PARSE_ERROR_PREVENTS_NARROWING")
			}
		}
	}
	return out
}

func positionalStateMentionOnly(s Snapshot, f Finding, ref SDKReference) bool {
	if f.Category != "CM-G06" || len(ref.Methods) == 0 {
		return false
	}
	facts := factsFor(s)
	if len(facts.CheckedWrites) == 0 || len(facts.UncheckedWrites) > 0 {
		return false
	}
	text := f.Suggestion
	if strings.Contains(text, "sdk.Instance.") || strings.Contains(text, "GetState") || strings.Contains(text, "DelState") {
		return false
	}
	// Only a position reference, not newly proposed state API invocation/code.
	re := regexp.MustCompile(`PutState\s*(?:调用)?\s*(?:之前|前)`)
	return re.MatchString(text) && !strings.Contains(re.ReplaceAllString(text, ""), "PutState")
}

func factCheckSummary(s Snapshot) string {
	f := factsFor(s)
	return fmt.Sprintf("numeric=%d order=%d checked_writes=%d unproved_writes=%d", len(f.Numeric), len(f.Orders), len(f.CheckedWrites), len(f.UncheckedWrites))
}
