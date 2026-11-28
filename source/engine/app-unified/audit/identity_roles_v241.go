package audit

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const IdentityRolePolicy241 = "source-original-vs-synthetic-boolean-roles/1.0"

type IdentityRoleCase241 struct {
	Matches            map[string]bool `json:"matches_same_full_source_references"`
	OriginalRejects    bool            `json:"original_source_guard_rejects"`
	ReplacementRejects bool            `json:"synthetic_inequality_or_rejects"`
}
type IdentityRoles241 struct {
	Actor                     string                `json:"actor"`
	Policy                    string                `json:"policy"`
	ID                        string                `json:"binding_id"`
	SourceDigest              string                `json:"source_digest"`
	BusinessPolicyDigest      string                `json:"business_policy_digest"`
	Evidence                  Evidence              `json:"original_guard_evidence"`
	OriginalExpression        string                `json:"original_rejection_expression"`
	ReplacementExpression     string                `json:"synthetic_replacement_expression"`
	OriginalNegatedMatchingOr string                `json:"original_equivalent_negated_matching_or"`
	Cases                     []IdentityRoleCase241 `json:"four_source_identity_match_classes"`
	Equivalent                bool                  `json:"original_and_synthetic_replacement_equivalent"`
	OriginalIsInequalityAnd   bool                  `json:"original_rejects_exactly_when_both_mismatch"`
	Scope                     string                `json:"scope"`
}

func identityRoles241(s Snapshot, f Finding) *IdentityRoles241 {
	if !s.effectiveConditions241 || f.Category != "CM-G06" || !identityReferenceEnabled201(s) || !sourceFixPins217(s) || !sourcePolicyPins241(s) || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok || len(guard.values) != 2 {
		return nil
	}
	fs := decisionFunctions(s)[guard.name]
	if len(fs) != 1 {
		return nil
	}
	fn := fs[0]
	names := []string{}
	methods := map[string]string{}
	for name := range guard.values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, stmt := range fn.decl.Body.List {
		if a, ok := stmt.(*ast.AssignStmt); ok && len(a.Lhs) == 2 && len(a.Rhs) == 1 {
			call, cok := a.Rhs[0].(*ast.CallExpr)
			id, iok := a.Lhs[0].(*ast.Ident)
			if cok && iok {
				method := sdkCallName(call, fn.unit.imports)
				if method == "GetSenderPk" || method == "GetSenderOrgId" {
					methods[id.Name] = method
				}
			}
		}
	}
	if len(methods) != 2 {
		return nil
	}
	requirement := CallerRequirement{}
	for name, value := range guard.values {
		switch methods[name] {
		case "GetSenderPk":
			requirement.PublicKey = value
		case "GetSenderOrgId":
			requirement.Organization = value
		default:
			return nil
		}
	}
	if requirement.PublicKey == "" || requirement.Organization == "" {
		return nil
	}
	var predicate ast.Expr
	var pe Evidence
	for _, stmt := range fn.decl.Body.List {
		g, ok := stmt.(*ast.IfStmt)
		if !ok || g.Init != nil || g.Else != nil || len(g.Body.List) != 1 {
			continue
		}
		seen := map[string]bool{}
		ast.Inspect(g.Cond, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if _, exists := guard.values[id.Name]; exists {
					seen[id.Name] = true
				}
			}
			return true
		})
		if len(seen) != 2 {
			continue
		}
		r, ok := g.Body.List[0].(*ast.ReturnStmt)
		if !ok {
			continue
		}
		allowed, known := (guardSource{imports: fn.unit.imports}).guardReturn(r, nil)
		if !known || allowed {
			return nil
		}
		if predicate != nil {
			return nil
		}
		predicate = g.Cond
		pe = fn.unit.evidence(g)
	}
	if predicate == nil || ValidateEvidence(s, pe) != nil {
		return nil
	}
	var buf bytes.Buffer
	if format.Node(&buf, token.NewFileSet(), predicate) != nil || buf.Len() > 4096 {
		return nil
	}
	a, b := names[0], names[1]
	reference := func(n string) string { return n + "==" + quoteString241(guard.values[n]) }
	result := &IdentityRoles241{Actor: "HOST_SOURCE_BOOLEAN_ROLE_VERIFIER", Policy: IdentityRolePolicy241, SourceDigest: s.Digest, BusinessPolicyDigest: Hash(JSON(s.Policy)), Evidence: pe, OriginalExpression: buf.String(), ReplacementExpression: a + "!=" + quoteString241(guard.values[a]) + " || " + b + "!=" + quoteString241(guard.values[b]), OriginalNegatedMatchingOr: "!(" + reference(a) + " || " + reference(b) + ")", Equivalent: true, OriginalIsInequalityAnd: true, Scope: "Original SOURCE guard evaluated separately from SYNTHETIC replacement expressions on the same full source references, four finite equality classes, successful SDK identity reads only. This is not authorization intent, identity authenticity, reachable write/commit, full prose proof or patch approval."}
	for _, av := range []bool{true, false} {
		for _, bv := range []bool{true, false} {
			values := map[string]string{}
			matches := map[string]bool{a: av, b: bv}
			pk, org := "", ""
			for name, v := range guard.values {
				if !matches[name] {
					v = otherString241(v, "__audit_nonmatching_identity__")
				}
				values[name] = v
				if methods[name] == "GetSenderPk" {
					pk = v
				} else {
					org = v
				}
			}
			allowed, known := (guardSource{fn.unit.file, fn.unit.fs, fn.decl, fn.unit.imports}).evaluate(pk, org, requirement)
			value, valid := identityPredicate200(predicate, values, 0)
			if !known || !valid || value.kind != 'b' || value.flag == allowed {
				return nil
			}
			original, replacement := !allowed, !av || !bv
			result.Equivalent = result.Equivalent && (original == replacement)
			result.OriginalIsInequalityAnd = result.OriginalIsInequalityAnd && (original == (!av && !bv))
			result.Cases = append(result.Cases, IdentityRoleCase241{matches, original, replacement})
		}
	}
	if !result.OriginalIsInequalityAnd {
		result.OriginalNegatedMatchingOr = ""
	}
	result.ID = "ibr_" + Hash(JSON(result))[:32]
	return result
}
func quoteString241(s string) string { return strconv.Quote(s) }

// These are explicit role/operator assertions only, not a natural-language
// theorem prover. A source countermodel blocks a positive equivalence assertion;
// absence of a match remains unreviewed rather than proving prose correct.
var originalReplacementRole241 = []*regexp.Regexp{
	regexp.MustCompile(`\|\|[^。；;\n]{0,160}(?:原|旧)[^。；;\n]{0,24}&&[^。；;\n]{0,80}?(等价|完全相同)`),
	regexp.MustCompile(`(?:原|旧)[^。；;\n]{0,24}&&[^。；;\n]{0,160}\|\|[^。；;\n]{0,80}?(等价|完全相同)`),
}

func identityRoleFailures241(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if !s.effectiveConditions241 || f.Category != "CM-G06" {
		return nil
	}
	needed := false
	for _, field := range []string{f.Reason, f.Preconditions, f.Suggestion, basis} {
		if strings.Contains(field, "&&") && strings.Contains(field, "||") && (strings.Contains(field, "等价") || strings.Contains(field, "完全相同")) {
			needed = true
		}
	}
	if !needed {
		return nil
	}
	p := identityRoles241(s, f)
	if p == nil || p.Equivalent || !p.OriginalIsInequalityAnd {
		return nil
	}
	out := []RepairFieldFailure{}
	for _, field := range []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		bad := false
		for _, pattern := range originalReplacementRole241 {
			for _, m := range pattern.FindAllStringSubmatchIndex(field.text, 16) {
				term := m[2]
				if !equivalenceClaimAsserted241(field.text, m[0], term) || quotedNonAdvice193(field.text, m[0], m[1]) || !runtimeTextAssertedForSource215(s, field.text, m[0], m[1]) {
					continue
				}
				bad = true
			}
		}
		if bad {
			out = append(out, RepairFieldFailure{field.name, "SOURCE_IDENTITY_ORIGINAL_REPLACEMENT_NOT_EQUIVALENT241", field.text})
		}
	}
	return out
}

var equivalenceNegation241 = regexp.MustCompile(`(?:不能认为|不能说|不是说|并非|不是|并不|不)[ \t]*$`)
var equivalenceOldQuote241 = regexp.MustCompile(`(?:旧|原)(?:错误说法|错误断言|错误示例)[：:][ \t]*$`)

func equivalencePrefixNegative241(prefix string) bool {
	negative := false
	prefix = strings.TrimRight(prefix, " `\"“「\t\r\n")
	for i := 0; i < 8; i++ {
		m := equivalenceNegation241.FindStringIndex(prefix)
		if m == nil {
			return negative
		}
		negative = !negative
		prefix = strings.TrimRight(prefix[:m[0]], " \t")
	}
	return true
}
func equivalenceClaimAsserted241(text string, start, term int) bool {
	// Polarity belongs to the explicit relation and its local quoted/negated
	// lead-in; an unrelated earlier negative sentence cannot erase a later claim.
	if equivalencePrefixNegative241(text[:term]) {
		return false
	}
	prefix := afterBoundary215(text[:start], "。；;\n")
	if equivalencePrefixNegative241(prefix) || equivalenceOldQuote241.MatchString(prefix) {
		return false
	}
	return true
}
