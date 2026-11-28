package audit

import (
	"go/ast"
	"go/parser"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type IdentityPredicateWitness202 struct {
	Actor            string            `json:"actor"`
	Version          string            `json:"version"`
	SourceDigest     string            `json:"source_digest"`
	SDKInterfaceSHA  string            `json:"sdk_interface_sha256"`
	Evidence         Evidence          `json:"guard_evidence"`
	Field            string            `json:"field"`
	Start            int               `json:"claim_start_byte"`
	End              int               `json:"claim_end_byte"`
	Claim            string            `json:"claimed_reference_characterization"`
	Expression       string            `json:"stated_predicate"`
	SourceExpression string            `json:"predicate_with_full_source_references"`
	SourceValues     map[string]string `json:"source_matching_reference_values"`
	StatedValues     map[string]string `json:"stated_matching_reference_values"`
	WitnessValues    map[string]string `json:"conditional_sdk_identity_values"`
	SourceMatches    bool              `json:"source_predicate_matches"`
	StatedMatches    bool              `json:"stated_predicate_matches"`
	Scope            string            `json:"scope"`
}

type IdentityUnresolvedReference202 struct {
	Actor           string            `json:"actor"`
	Version         string            `json:"version"`
	SourceDigest    string            `json:"source_digest"`
	SDKInterfaceSHA string            `json:"sdk_interface_sha256"`
	Evidence        Evidence          `json:"guard_evidence"`
	Field           string            `json:"field"`
	Start           int               `json:"claim_start_byte"`
	End             int               `json:"claim_end_byte"`
	Claim           string            `json:"unresolved_reference"`
	SourceValues    map[string]string `json:"source_matching_reference_values"`
	Scope           string            `json:"scope"`
}

var identityPredicateAtom202 = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*(==|!=)\s*("(?:[^"\\]|\\.)*")`)
var identityBareReference202 = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*(?:==|!=)\s*[A-Za-z0-9_-]+(?:\.\.\.|…)`)
var identitySample202 = regexp.MustCompile(`选定测试身份|具体攻击者输入|示例输入|反例输入|chosen test|example input|例如|比如`)

type identityParsedPredicate202 struct {
	start, end       int
	text, sourceText string
	expr, sourceExpr ast.Expr
	values           map[string]string
}

// Normalize only connector gaps, never characters inside quoted identity values.
func identityPredicateGap202(gap string) (string, bool) {
	gap = strings.NewReplacer("并且", "&&", "而且", "&&", "且", "&&", "但", "&&", "或者", "||", "或", "||", "，", "", ",", "", "（", "(", "）", ")", "`", "").Replace(gap)
	for _, r := range gap {
		if !unicode.IsSpace(r) && !strings.ContainsRune("&|()!", r) {
			return "", false
		}
	}
	return gap, true
}

func identityAtomBoundary202(text string, start int) bool {
	if start == 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(text[:start])
	return r != '.' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// Four atoms, the same two references repeated twice, and an XOR truth table.
// This does not parse arbitrary natural-language conditions or execute Go code.
func parseExpandedIdentity202(clause string, source map[string]string) (identityParsedPredicate202, bool) {
	atoms := identityPredicateAtom202.FindAllStringSubmatchIndex(clause, -1)
	if len(atoms) != 4 || len(source) != 2 {
		return identityParsedPredicate202{}, false
	}
	values := map[string]string{}
	counts := map[string]int{}
	for _, a := range atoms {
		name := clause[a[2]:a[3]]
		value, e := strconv.Unquote(clause[a[6]:a[7]])
		if _, ok := source[name]; !ok || e != nil || !identityAtomBoundary202(clause, a[0]) {
			return identityParsedPredicate202{}, false
		}
		if old, exists := values[name]; exists && old != value {
			return identityParsedPredicate202{}, false
		}
		values[name] = value
		counts[name]++
	}
	if len(values) != 2 {
		return identityParsedPredicate202{}, false
	}
	for name := range source {
		if counts[name] != 2 {
			return identityParsedPredicate202{}, false
		}
	}
	start, end := atoms[0][0], atoms[3][1]
	for start > 0 {
		r, n := utf8.DecodeLastRuneInString(clause[:start])
		if !unicode.IsSpace(r) && !strings.ContainsRune("(（`", r) {
			break
		}
		start -= n
	}
	for end < len(clause) {
		r, n := utf8.DecodeRuneInString(clause[end:])
		if !unicode.IsSpace(r) && !strings.ContainsRune(")）`", r) {
			break
		}
		end += n
	}
	var stated, grounded strings.Builder
	pos := start
	for _, a := range atoms {
		gap, ok := identityPredicateGap202(clause[pos:a[0]])
		if !ok {
			return identityParsedPredicate202{}, false
		}
		stated.WriteString(gap)
		grounded.WriteString(gap)
		name, op := clause[a[2]:a[3]], clause[a[4]:a[5]]
		stated.WriteString(name + op + strconv.Quote(values[name]))
		grounded.WriteString(name + op + strconv.Quote(source[name]))
		pos = a[1]
	}
	gap, ok := identityPredicateGap202(clause[pos:end])
	if !ok {
		return identityParsedPredicate202{}, false
	}
	stated.WriteString(gap)
	grounded.WriteString(gap)
	expr, e := parser.ParseExpr(stated.String())
	sourceExpr, e2 := parser.ParseExpr(grounded.String())
	if e != nil || e2 != nil {
		return identityParsedPredicate202{}, false
	}
	names := []string{}
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, x := range []bool{true, false} {
		for _, y := range []bool{true, false} {
			concrete := map[string]string{}
			for i, match := range []bool{x, y} {
				name := names[i]
				concrete[name] = values[name]
				if !match {
					concrete[name] += "#other-equality-class"
				}
			}
			got, known := identityPredicate200(expr, concrete, 0)
			if !known || got.kind != 'b' || got.flag != (x != y) {
				return identityParsedPredicate202{}, false
			}
		}
	}
	return identityParsedPredicate202{start: start, end: end, text: stated.String(), sourceText: grounded.String(), expr: expr, sourceExpr: sourceExpr, values: values}, true
}

func identityReferenceAnalysis202(s Snapshot, f Finding, basis string) ([]IdentityPredicateWitness202, []IdentityUnresolvedReference202) {
	if s.legacyIdentityPredicates202 || !identityReferenceEnabled201(s) || f.Category != "CM-G06" || len(s.Policy.Callers) != 0 {
		return nil, nil
	}
	relevant := false
	for _, text := range []string{f.Preconditions, basis} {
		if len(text) <= 8192 && (len(identityPredicateAtom202.FindAllStringIndex(text, 5)) >= 4 || identityBareReference202.MatchString(text)) {
			relevant = true
		}
	}
	if !relevant {
		return nil, nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok || len(guard.values) != 2 {
		return nil, nil
	}
	names := []string{}
	for name := range guard.values {
		names = append(names, name)
	}
	sort.Strings(names)
	witnesses := []IdentityPredicateWitness202{}
	unresolved := []IdentityUnresolvedReference202{}
	for _, field := range []struct{ name, text string }{{"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, loc := range identityReferenceClause201.FindAllStringIndex(field.text, -1) {
			clause := field.text[loc[0]:loc[1]]
			if identitySample202.MatchString(clause) {
				continue
			}
			for _, atom := range identityBareReference202.FindAllStringSubmatchIndex(clause, -1) {
				name := clause[atom[2]:atom[3]]
				if _, known := guard.values[name]; !known || !identityAtomBoundary202(clause, atom[0]) {
					continue
				}
				start, end := loc[0]+atom[0], loc[0]+atom[1]
				if excludedOccurrence190(field.text, start, end) || quotedNonAdvice193(field.text, start, end) {
					continue
				}
				unresolved = append(unresolved, IdentityUnresolvedReference202{Actor: "HOST_SOURCE_VERIFIER", Version: "source-identity-predicate/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Evidence: guard.evidence, Field: field.name, Start: start, End: end, Claim: field.text[start:end], SourceValues: guard.values, Scope: "Unquoted pseudo-literal with ellipsis has no defined binding to the full SDK identity reference. This is an ambiguity requiring field correction, NOT a concrete false predicate or an exploit witness. Use the exact full value or unambiguous prose referring to the configured source value; do not invent caller authority, SDK effects or tested patches."})
			}
			parsed, known := parseExpandedIdentity202(clause, guard.values)
			if !known || excludedOccurrence190(field.text, loc[0]+parsed.start, loc[0]+parsed.end) || quotedNonAdvice193(field.text, loc[0]+parsed.start, loc[0]+parsed.end) {
				continue
			}
			choices := map[string][]string{}
			for _, name := range names {
				v := []string{guard.values[name]}
				if parsed.values[name] != v[0] {
					v = append(v, parsed.values[name])
				}
				other := guard.values[name] + "#other-equality-class"
				for other == guard.values[name] || other == parsed.values[name] {
					other += "#"
				}
				choices[name] = append(v, other)
			}
			found := false
			for _, a := range choices[names[0]] {
				for _, b := range choices[names[1]] {
					concrete := map[string]string{names[0]: a, names[1]: b}
					stated, ok1 := identityPredicate200(parsed.expr, concrete, 0)
					grounded, ok2 := identityPredicate200(parsed.sourceExpr, concrete, 0)
					if !ok1 || !ok2 || stated.kind != 'b' || grounded.kind != 'b' || stated.flag == grounded.flag {
						continue
					}
					witnesses = append(witnesses, IdentityPredicateWitness202{Actor: "HOST_SOURCE_VERIFIER", Version: "source-identity-predicate/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Evidence: guard.evidence, Field: field.name, Start: loc[0], End: loc[1], Claim: clause, Expression: parsed.text, SourceExpression: parsed.sourceText, SourceValues: guard.values, StatedValues: parsed.values, WitnessValues: concrete, SourceMatches: grounded.flag, StatedMatches: stated.flag, Scope: "Successful SDK reads, bounded four-atom expanded XOR identity-match formula only. Replacing its stated reference literals with the FULL source references changes this concrete classification. The table is not proof of the whole precondition, caller existence/authority, external all/any policy, runtime reachability, ledger effects or a tested patch. Explicit chosen attacker samples and unsupported syntax are outside this proof."})
					found = true
					break
				}
				if found {
					break
				}
			}
		}
	}
	return witnesses, unresolved
}

func identityPredicateFieldFailures202(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	witnesses, unresolved := identityReferenceAnalysis202(s, f, basis)
	out := []RepairFieldFailure{}
	seen := map[string]bool{}
	add := func(field, check string) {
		if seen[field+check] {
			return
		}
		seen[field+check] = true
		text := f.Preconditions
		if field == "basis" {
			text = basis
		}
		out = append(out, RepairFieldFailure{field, check, text})
	}
	for _, w := range witnesses {
		add(w.Field, "SOURCE_IDENTITY_EXPANDED_REFERENCE_MISMATCH")
	}
	for _, w := range unresolved {
		add(w.Field, "SOURCE_IDENTITY_REFERENCE_UNRESOLVED")
	}
	return out
}
