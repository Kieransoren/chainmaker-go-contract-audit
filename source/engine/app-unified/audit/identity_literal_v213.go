package audit

import (
	"go/ast"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const IdentityLiteralPolicy213 = "source-policy-identity-literal/1.0"

type IdentityLiteralWitness213 struct {
	HelperContextR06     *HelperContextR06 `json:"host_helper_context_r06,omitempty"`
	Actor                string            `json:"actor"`
	Policy               string            `json:"policy"`
	SourceDigest         string            `json:"source_digest"`
	BusinessPolicyDigest string            `json:"business_policy_digest"`
	SDKStatus            string            `json:"sdk_reference_status"`
	SDKInterfaceSHA      string            `json:"sdk_reference_sha256"`
	Guard                string            `json:"guard"`
	Variable             string            `json:"source_local_variable"`
	SDKMethod            string            `json:"source_sdk_identity_method"`
	SourceReference      string            `json:"source_and_policy_reference"`
	ProposedReference    string            `json:"proposed_reference"`
	Evidence             Evidence          `json:"guard_evidence"`
	ReadEvidence         Evidence          `json:"sdk_read_evidence"`
	Field                string            `json:"field"`
	Start                int               `json:"proposal_start_byte"`
	End                  int               `json:"proposal_end_byte"`
	Quote                string            `json:"proposed_comparison"`
	Scope                string            `json:"scope"`
}

type identityLiteralLocal213 struct {
	name, method, expected, guard string
	evidence, read                Evidence
}

// Bind only explicit policy references that agree with unique literal
// comparisons against directly read, unreassigned SDK identity locals.
// No original whole-predicate or deployed SDK/VM behavior is inferred.
func identityLiteralLocals213(s Snapshot, f Finding) []identityLiteralLocal213 {
	if !s.identityLiterals213 || f.Category != "CM-G06" || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" && ref.Status != "REFERENCE_ONLY_UNDECLARED_SDK" {
		return nil
	}
	var x *flowIndex211
	if a := s.closedFlowAnalysis211; a != nil && a.SourceDigest == s.Digest {
		x = a.index
	}
	if x == nil {
		x = indexFlows211(s)
	}
	if x == nil || x.names["error"] != 0 {
		return nil
	}
	policies := map[string][]CallerRequirement{}
	for method, guard := range s.Policy.Protected {
		if r, ok := s.Policy.Callers[method]; ok && (r.Match == "all" || r.Match == "any") {
			policies[guard] = append(policies[guard], r)
		}
	}
	groups := [][]identityLiteralLocal213{}
	for guard, requirements := range policies {
		functions := x.functions[guard]
		if len(functions) != 1 || len(requirements) == 0 {
			continue
		}
		fn := functions[0]
		decl := fn.decl
		if decl.Body == nil || decl.Type.Params.NumFields() != 0 || decl.Type.Results == nil || decl.Type.Results.NumFields() != 1 {
			continue
		}
		r, ok := decl.Type.Results.List[0].Type.(*ast.Ident)
		if !ok || r.Name != "error" || r.Obj != nil {
			continue
		}
		evidence := fn.unit.evidence(decl)
		if !factOverlaps(evidence, f.Evidence) {
			continue
		}
		locals := map[*ast.Object]identityLiteralLocal213{}
		methods := map[string]bool{}
		valid := true
		for _, stmt := range decl.Body.List {
			a, ok := stmt.(*ast.AssignStmt)
			if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
				continue
			}
			c, ok := a.Rhs[0].(*ast.CallExpr)
			if !ok || len(c.Args) != 0 || c.Ellipsis.IsValid() {
				continue
			}
			method := sdkCallName(c, fn.unit.imports)
			if method != "GetSenderPk" && method != "GetSenderOrgId" {
				continue
			}
			id, ok := a.Lhs[0].(*ast.Ident)
			if !ok || id.Name == "_" || id.Obj == nil || id.Obj.Decl != a || methods[method] {
				valid = false
				break
			}
			methods[method] = true
			expected := ""
			for i, p := range requirements {
				v := p.PublicKey
				if method == "GetSenderOrgId" {
					v = p.Organization
				}
				if v == "" || i > 0 && v != expected {
					valid = false
					break
				}
				expected = v
			}
			if !valid {
				break
			}
			locals[id.Obj] = identityLiteralLocal213{id.Name, method, expected, guard, evidence, fn.unit.evidence(c)}
		}
		if !valid || len(locals) == 0 {
			continue
		}
		assignments := map[*ast.Object]int{}
		values := map[*ast.Object]map[string]bool{}
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				valid = false
				return false
			}
			if a, ok := n.(*ast.AssignStmt); ok {
				for _, left := range a.Lhs {
					if id, ok := left.(*ast.Ident); ok {
						if _, bound := locals[id.Obj]; bound {
							assignments[id.Obj]++
						}
					}
				}
			}
			if inc, ok := n.(*ast.IncDecStmt); ok {
				if id, ok := inc.X.(*ast.Ident); ok {
					if _, bound := locals[id.Obj]; bound {
						valid = false
					}
				}
			}
			b, ok := n.(*ast.BinaryExpr)
			if !ok || b.Op != token.EQL && b.Op != token.NEQ {
				return true
			}
			for _, pair := range [][2]ast.Expr{{b.X, b.Y}, {b.Y, b.X}} {
				id, ok := pair[0].(*ast.Ident)
				literal, ok2 := pair[1].(*ast.BasicLit)
				if !ok || !ok2 || literal.Kind != token.STRING {
					continue
				}
				if _, bound := locals[id.Obj]; !bound {
					continue
				}
				v, e := strconv.Unquote(literal.Value)
				if e != nil {
					valid = false
					continue
				}
				if values[id.Obj] == nil {
					values[id.Obj] = map[string]bool{}
				}
				values[id.Obj][v] = true
			}
			return true
		})
		bound := []identityLiteralLocal213{}
		for obj, local := range locals {
			if assignments[obj] != 1 || len(values[obj]) != 1 || !values[obj][local.expected] {
				valid = false
				break
			}
			bound = append(bound, local)
		}
		if valid {
			sort.Slice(bound, func(i, j int) bool { return bound[i].name < bound[j].name })
			groups = append(groups, bound)
		}
	}
	if len(groups) != 1 {
		return helperIdentityLocalsR06(s, f)
	}
	return groups[0]
}

var identityReplacement213 = regexp.MustCompile(`(?i)改为|改成|替换(?:为|成)?|调整为|\breplace\b|\buse\b`)
var identityLiteralAtom213 = regexp.MustCompile("([A-Za-z_][A-Za-z0-9_]*)\\s*(?:==|!=)\\s*(\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)")
var identityLiteralReverse213 = regexp.MustCompile("(\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`)\\s*(?:==|!=)\\s*([A-Za-z_][A-Za-z0-9_]*)")
var identityDiagnostic213 = regexp.MustCompile(`测试|攻击者|负例|反例输入|示例身份|test identity`)
var identityAdviceFunction213 = regexp.MustCompile(`\b(?:func|type)\b`)
var identityEnglishProhibition213 = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never|must\s+not)\s+(?:replace|use)\s*$`)
var identityFutureApproval213 = regexp.MustCompile(`(?:若|如果|如需|如确需)[^。；;\n]{0,120}(?:业务批准|业务审批|另行批准|单独批准)`)
var identityLogData213 = regexp.MustCompile(`(?:日志|报错|提示)(?:内容|文本|字符串)`)

type identityLiteralAtomMatch213 struct{ start, end, nameStart, nameEnd, literalStart, literalEnd int }

func identityLiteralAtoms213(text string) []identityLiteralAtomMatch213 {
	out := []identityLiteralAtomMatch213{}
	for _, m := range identityLiteralAtom213.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, identityLiteralAtomMatch213{m[0], m[1], m[2], m[3], m[4], m[5]})
	}
	for _, m := range identityLiteralReverse213.FindAllStringSubmatchIndex(text, -1) {
		if m[5] < len(text) {
			r, _ := utf8.DecodeRuneInString(text[m[5]:])
			if r == '.' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) {
				continue
			}
		}
		out = append(out, identityLiteralAtomMatch213{m[0], m[1], m[4], m[5], m[2], m[3]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

func identityExplicitAlternative213(before string) bool {
	m := identityFutureApproval213.FindStringIndex(before)
	if m == nil {
		return false
	}
	tail := before[m[1]:]
	return !strings.Contains(tail, "主修复") && !strings.Contains(tail, "当前修复")
}

func identityLiteralBoundary213(text string, start int) bool {
	if identityAtomBoundary202(text, start) {
		return true
	}
	for _, word := range []string{"改为", "改成", "替换为", "替换成", "调整为"} {
		if strings.HasSuffix(text[:start], word) {
			return true
		}
	}
	return false
}

func identityLiteralWitnesses213(s Snapshot, f Finding) []IdentityLiteralWitness213 {
	bound := identityLiteralLocals213(s, f)
	if len(bound) == 0 {
		return nil
	}
	text := f.Suggestion
	ref := sdkReference(s)
	out := []IdentityLiteralWitness213{}
	for _, m := range identityLiteralAtoms213(text) {
		start, end := m.start, m.end
		if !identityLiteralBoundary213(text, start) || negativeCodeExample190(text, start, end) || quotedNonAdvice193(text, start, end) {
			continue
		}
		if critic, negated := quotedCriticismScope207(text, start, end); critic && !negated {
			continue
		}
		before := text[:start]
		for _, sep := range []string{"。", "；", ";", "\n"} {
			if cut := strings.LastIndex(before, sep); cut >= 0 {
				before = before[cut+len(sep):]
			}
		}
		if !identityReplacement213.MatchString(before) || identityDiagnostic213.MatchString(before) || identityAdviceFunction213.MatchString(before) || identityEnglishProhibition213.MatchString(before) || identityExplicitAlternative213(before) || identityLogData213.MatchString(before) {
			continue
		}
		value, e := strconv.Unquote(text[m.literalStart:m.literalEnd])
		if e != nil {
			continue
		}
		name := text[m.nameStart:m.nameEnd]
		for _, local := range bound {
			if local.name != name || local.expected == value {
				continue
			}
			out = append(out, IdentityLiteralWitness213{Actor: "HOST_IDENTITY_REFERENCE_VERIFIER", Policy: IdentityLiteralPolicy213, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), SDKStatus: ref.Status, SDKInterfaceSHA: ref.InterfaceSHA, Guard: local.guard, Variable: local.name, SDKMethod: local.method, SourceReference: local.expected, ProposedReference: value, Evidence: local.evidence, ReadEvidence: local.read, Field: "suggestion", Start: start, End: end, Quote: text[start:end], Scope: "Bounded suggestion replacement literal differs from agreeing source/public-policy identity reference. Direct canonical SDK local, unique guard/source evidence, no reassignment or callbacks. Syntax/reference mismatch only; not arbitrary patch acceptance, whole-predicate equivalence, deployed SDK/VM or owner-execution proof."})
			if ctx := helperContextForFindingR06(s, f); ctx != nil && ctx.Identity != nil {
				out[len(out)-1].HelperContextR06 = ctx
				out[len(out)-1].Scope = "Canonical SDK identity locals bound through one pure Boolean helper and agreeing full policy literals; source-only literal replacement mismatch. No executed identity, reachable write/commit, whole-predicate or patch approval."
			}
		}
	}
	return out
}

func identityLiteralFieldFailures213(s Snapshot, f Finding) []RepairFieldFailure {
	if len(identityLiteralWitnesses213(s, f)) == 0 {
		return nil
	}
	return []RepairFieldFailure{{"suggestion", "IDENTITY_ADVICE_BOUND_LITERAL_CHANGED", f.Suggestion}}
}
