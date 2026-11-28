package audit

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A counterexample to an isolated rejection-condition recommendation. It does
// not approve a complete suggested program, infer all/any policy, or execute it.
type IdentityAdviceWitness200 struct {
	Actor           string            `json:"actor"`
	Version         string            `json:"version"`
	SourceDigest    string            `json:"source_digest"`
	SDKInterfaceSHA string            `json:"sdk_interface_sha256"`
	Guard           string            `json:"guard"`
	Evidence        Evidence          `json:"guard_evidence"`
	Values          map[string]string `json:"source_matching_identity_values"`
	Field           string            `json:"field"`
	Start           int               `json:"proposal_start_byte"`
	End             int               `json:"proposal_end_byte"`
	Proposal        string            `json:"proposed_rejection_statement"`
	Scope           string            `json:"scope"`
}

type identityGuard200 struct {
	name     string
	evidence Evidence
	values   map[string]string
	imports  map[string]string
}

// Infer one existing matching valuation, never the intended authorization
// policy. The original bounded guard must actually admit that valuation with
// nil SDK identity-read errors. More than one literal per identity is unknown.
func boundIdentityGuard200(s Snapshot, f Finding) (identityGuard200, bool) {
	if f.Category != "CM-G06" || ValidateEvidence(s, f.Evidence) != nil || sdkReference(s).Status != "DECLARED_VERSION_MATCH" {
		return identityGuard200{}, false
	}
	functions := decisionFunctions(s)
	names := []string{}
	seen := map[string]bool{}
	for _, name := range s.Policy.Protected {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	matches := []identityGuard200{}
	for _, name := range names {
		fs := functions[name]
		if len(fs) != 1 {
			continue
		}
		fn := fs[0]
		decl := fn.decl
		if decl.Type.Params.NumFields() != 0 || decl.Type.Results == nil || decl.Type.Results.NumFields() != 1 {
			continue
		}
		ret, ok := decl.Type.Results.List[0].Type.(*ast.Ident)
		if !ok || ret.Name != "error" {
			continue
		}
		ev := fn.unit.evidence(decl)
		if !factOverlaps(ev, f.Evidence) {
			continue
		}
		bindings := map[*ast.Object]string{}
		methods := map[string]bool{}
		valid := true
		for _, stmt := range decl.Body.List {
			a, ok := stmt.(*ast.AssignStmt)
			if !ok {
				continue
			}
			if len(a.Lhs) != 2 || len(a.Rhs) != 1 {
				valid = false
				break
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			call, ok2 := a.Rhs[0].(*ast.CallExpr)
			if !ok || !ok2 || id.Obj == nil || id.Name == "_" || len(call.Args) != 0 {
				valid = false
				break
			}
			method := sdkCallName(call, fn.unit.imports)
			if (method != "GetSenderPk" && method != "GetSenderOrgId") || methods[method] {
				valid = false
				break
			}
			bindings[id.Obj] = method
			methods[method] = true
		}
		if !valid || len(bindings) == 0 {
			continue
		}
		literals := map[*ast.Object]map[string]bool{}
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			b, ok := n.(*ast.BinaryExpr)
			if !ok || (b.Op != token.EQL && b.Op != token.NEQ) {
				return true
			}
			for _, pair := range [][2]ast.Expr{{b.X, b.Y}, {b.Y, b.X}} {
				id, ok := pair[0].(*ast.Ident)
				literal, ok2 := pair[1].(*ast.BasicLit)
				if !ok || !ok2 || literal.Kind != token.STRING || bindings[id.Obj] == "" {
					continue
				}
				text, e := strconv.Unquote(literal.Value)
				if e != nil {
					continue
				}
				if literals[id.Obj] == nil {
					literals[id.Obj] = map[string]bool{}
				}
				literals[id.Obj][text] = true
			}
			return true
		})
		values := map[string]string{}
		requirement := CallerRequirement{}
		for obj, method := range bindings {
			if len(literals[obj]) != 1 {
				valid = false
				break
			}
			for value := range literals[obj] {
				values[obj.Name] = value
				if method == "GetSenderPk" {
					requirement.PublicKey = value
				} else {
					requirement.Organization = value
				}
			}
		}
		if !valid {
			continue
		}
		g := guardSource{fn.unit.file, fn.unit.fs, decl, fn.unit.imports}
		allowed, known := g.evaluate(requirement.PublicKey, requirement.Organization, requirement)
		if !known || !allowed {
			continue
		}
		matches = append(matches, identityGuard200{name, ev, values, fn.unit.imports})
	}
	if len(matches) != 1 {
		return identityGuard200{}, false
	}
	return matches[0], true
}

var identityIf200 = regexp.MustCompile(`\bif\s`)
var identityOldExample200 = regexp.MustCompile(`(?:原代码|旧代码|原条件|当前代码|错误示例|反例)(?:为|是|如下)?[：:]?\s*$`)
var identityWholeProgram200 = regexp.MustCompile(`\b(?:func|var|const)\b|:=`)

func identityExcluded200(text string, start, end int) bool {
	if negativeCodeExample190(text, start, end) || quotedNonAdvice193(text, start, end) {
		return true
	}
	before := strings.TrimRight(text[:start], "`\"“「 \t\r\n")
	line := text[:start]
	if cut := strings.LastIndexByte(line, '\n'); cut >= 0 {
		line = line[cut+1:]
	}
	if strings.Contains(line, "//") || strings.LastIndex(text[:start], "/*") > strings.LastIndex(text[:start], "*/") {
		return true
	}
	// A whole-program example may rebind the same variable names. This checker
	// proves only an isolated condition replacement in the original guard.
	clause := before
	if cut := strings.LastIndex(clause, "。"); cut >= 0 {
		clause = clause[cut+len("。"):]
	}
	if identityWholeProgram200.MatchString(clause) {
		return true
	}
	return identityOldExample200.MatchString(before)
}

// Tokenize a bounded fragment so braces inside strings/comments do not delimit
// the example. This parses data only; uploaded source and advice are not run.
func identityIfFragment200(text string, start int) (string, int) {
	remaining := text[start:]
	if len(remaining) > 8192 {
		remaining = remaining[:8192]
	}
	fs := token.NewFileSet()
	file := fs.AddFile("suggestion", -1, len(remaining))
	var scan scanner.Scanner
	scan.Init(file, []byte(remaining), func(token.Position, string) {}, 0)
	depth := 0
	opened := false
	for count := 0; count < 1024; count++ {
		pos, tok, _ := scan.Scan()
		if tok == token.EOF {
			return "", 0
		}
		if tok == token.LBRACE {
			opened = true
			depth++
			if depth > 8 {
				return "", 0
			}
		}
		if tok == token.RBRACE && opened {
			depth--
			if depth == 0 {
				end := file.Offset(pos) + 1
				return remaining[:end], start + end
			}
		}
	}
	return "", 0
}

// Concrete equality evaluation is separate from the policy equality-class
// evaluator: a different literal is known to be different, not an unknown class.
func identityPredicate200(e ast.Expr, values map[string]string, depth int) (guardValue, bool) {
	if depth > 16 {
		return guardValue{}, false
	}
	switch n := e.(type) {
	case *ast.Ident:
		v, ok := values[n.Name]
		return guardValue{kind: 's', text: v}, ok
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			v, e := strconv.Unquote(n.Value)
			return guardValue{kind: 's', text: v}, e == nil
		}
	case *ast.ParenExpr:
		return identityPredicate200(n.X, values, depth+1)
	case *ast.UnaryExpr:
		v, ok := identityPredicate200(n.X, values, depth+1)
		if ok && v.kind == 'b' && n.Op == token.NOT {
			return guardValue{kind: 'b', flag: !v.flag}, true
		}
	case *ast.BinaryExpr:
		a, ok := identityPredicate200(n.X, values, depth+1)
		b, ok2 := identityPredicate200(n.Y, values, depth+1)
		if !ok || !ok2 {
			return guardValue{}, false
		}
		if a.kind == 's' && b.kind == 's' && (n.Op == token.EQL || n.Op == token.NEQ) {
			same := a.text == b.text
			if n.Op == token.NEQ {
				same = !same
			}
			return guardValue{kind: 'b', flag: same}, true
		}
		if a.kind == 'b' && b.kind == 'b' {
			if n.Op == token.LAND {
				return guardValue{kind: 'b', flag: a.flag && b.flag}, true
			}
			if n.Op == token.LOR {
				return guardValue{kind: 'b', flag: a.flag || b.flag}, true
			}
		}
	}
	return guardValue{}, false
}

func identityAdviceWitnesses200(s Snapshot, f Finding, basis string) []IdentityAdviceWitness200 {
	if s.legacyIdentityAdvice200 || s.legacyReviewBounds || s.legacyDomainReview || f.Category != "CM-G06" || (!strings.Contains(f.Suggestion, "if") && !strings.Contains(basis, "if")) {
		return nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok {
		return nil
	}
	out := []IdentityAdviceWitness200{}
	for _, field := range []struct{ name, text string }{{"suggestion", f.Suggestion}, {"basis", basis}} {
		for _, loc := range identityIf200.FindAllStringIndex(field.text, -1) {
			fragment, end := identityIfFragment200(field.text, loc[0])
			if fragment == "" || identityExcluded200(field.text, loc[0], end) {
				continue
			}
			tree, e := parser.ParseFile(token.NewFileSet(), "suggested.go", "package p\nfunc proposed(){"+fragment+"}", 0)
			if e != nil {
				continue
			}
			body := tree.Decls[0].(*ast.FuncDecl).Body
			if len(body.List) != 1 {
				continue
			}
			stmt, ok := body.List[0].(*ast.IfStmt)
			if !ok || stmt.Init != nil || stmt.Else != nil || len(stmt.Body.List) != 1 {
				continue
			}
			ret, ok := stmt.Body.List[0].(*ast.ReturnStmt)
			if !ok {
				continue
			}
			imports := map[string]string{"fmt": "fmt", "errors": "errors"}
			for k, v := range guard.imports {
				imports[k] = v
			}
			g := guardSource{imports: imports}
			allowed, known := g.guardReturn(ret, map[string]guardValue{})
			if !known || allowed {
				continue
			}
			referencesIdentity := false
			ast.Inspect(stmt.Cond, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if _, exists := guard.values[id.Name]; exists {
						referencesIdentity = true
					}
				}
				return true
			})
			value, known := identityPredicate200(stmt.Cond, guard.values, 0)
			if !referencesIdentity || !known || value.kind != 'b' || !value.flag {
				continue
			}
			out = append(out, IdentityAdviceWitness200{Actor: "HOST_SOURCE_VERIFIER", Version: "source-identity-advice/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Guard: guard.name, Evidence: guard.evidence, Values: guard.values, Field: field.name, Start: loc[0], End: end, Proposal: fragment, Scope: "With successful SDK identity reads, the original bounded guard allows these source-literal identity values. This isolated proposed rejection predicate instead returns a literal error for them. Preserve the original values in a condition-only repair; an intentional identity migration needs separate explicit policy review. No all/any policy, complete patch, deployment, reachability or ledger behavior is certified."})
		}
	}
	return out
}

func identityAdviceFieldFailures200(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	seen := map[string]bool{}
	for _, w := range identityAdviceWitnesses200(s, f, basis) {
		if !seen[w.Field] {
			seen[w.Field] = true
			text := f.Suggestion
			if w.Field == "basis" {
				text = basis
			}
			out = append(out, RepairFieldFailure{w.Field, "ADVICE_REJECTS_SOURCE_ALLOWED_IDENTITY", text})
		}
	}
	return out
}
