package audit

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type IdentityReferenceWitness201 struct {
	Actor            string            `json:"actor"`
	Version          string            `json:"version"`
	SourceDigest     string            `json:"source_digest"`
	SDKInterfaceSHA  string            `json:"sdk_interface_sha256"`
	Evidence         Evidence          `json:"guard_evidence"`
	Field            string            `json:"field"`
	Start            int               `json:"claim_start_byte"`
	End              int               `json:"claim_end_byte"`
	Claim            string            `json:"claimed_reference_characterization"`
	SourceValues     map[string]string `json:"source_matching_reference_values"`
	StatedValues     map[string]string `json:"stated_matching_reference_values"`
	WitnessValues    map[string]string `json:"conditional_sdk_identity_values"`
	SourceExactlyOne bool              `json:"source_exactly_one"`
	StatedExactlyOne bool              `json:"stated_exactly_one"`
	Scope            string            `json:"scope"`
}

type IdentityBooleanCase201 struct {
	Matches map[string]bool `json:"matches_same_full_source_values"`
	Left    bool            `json:"inequality_or_rejects"`
	Right   bool            `json:"negated_matching_and_rejects"`
}
type IdentityBooleanEquivalence201 struct {
	OriginalSourceRoles241 *IdentityRoles241        `json:"original_source_roles241,omitempty"`
	ExpressionRole241      string                   `json:"expression_role241,omitempty"`
	Actor                  string                   `json:"actor"`
	SourceDigest           string                   `json:"source_digest"`
	SDKInterfaceSHA        string                   `json:"sdk_interface_sha256"`
	Evidence               Evidence                 `json:"guard_evidence"`
	Left                   string                   `json:"inequality_or"`
	Right                  string                   `json:"negated_matching_and"`
	Cases                  []IdentityBooleanCase201 `json:"cases"`
	Scope                  string                   `json:"scope"`
}

func identityReferenceEnabled201(s Snapshot) bool {
	return !s.legacyIdentityReferences201 && !s.legacyIdentityAdvice200 && !s.legacyReviewBounds && !s.legacyDomainReview
}

var identityReferenceClause201 = regexp.MustCompile(`[^。；;\n]+`)
var identityReferenceAtom201 = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*==\s*("(?:[^"\\]|\\.)*")`)
var identityExactlyOne201 = regexp.MustCompile(`恰好(?:一个|一项)|(?:至少一个|之一).*(?:不同时满足|而非两者同时|并非两者同时)`)
var identitySelectedInput201 = regexp.MustCompile(`选定测试身份|具体攻击者输入|示例输入|反例输入|chosen test|example input`)

func identityReferenceWitnesses201(s Snapshot, f Finding, basis string) []IdentityReferenceWitness201 {
	if !identityReferenceEnabled201(s) || f.Category != "CM-G06" || len(s.Policy.Callers) != 0 {
		return nil
	}
	if !identityExactlyOne201.MatchString(f.Preconditions) && !identityExactlyOne201.MatchString(basis) {
		return nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok || len(guard.values) != 2 {
		return nil
	}
	names := []string{}
	for name := range guard.values {
		names = append(names, name)
	}
	sort.Strings(names)
	out := []IdentityReferenceWitness201{}
	for _, field := range []struct{ name, text string }{{"preconditions", f.Preconditions}, {"basis", basis}} {
		for _, clauseRange := range identityReferenceClause201.FindAllStringIndex(field.text, -1) {
			clause := field.text[clauseRange[0]:clauseRange[1]]
			if !identityExactlyOne201.MatchString(clause) || identitySelectedInput201.MatchString(clause) {
				continue
			}
			atoms := identityReferenceAtom201.FindAllStringSubmatchIndex(clause, -1)
			if len(atoms) != 2 {
				continue
			}
			between := clause[atoms[0][1]:atoms[1][0]]
			if !strings.Contains(between, "或") && !strings.Contains(between, "||") {
				continue
			}
			start, end := clauseRange[0]+atoms[0][0], clauseRange[0]+atoms[1][1]
			if excludedOccurrence190(field.text, start, end) || quotedNonAdvice193(field.text, start, end) {
				continue
			}
			stated := map[string]string{}
			valid := true
			for _, atom := range atoms {
				name := clause[atom[2]:atom[3]]
				literal := clause[atom[4]:atom[5]]
				value, e := strconv.Unquote(literal)
				if _, exists := guard.values[name]; !exists || e != nil {
					valid = false
					break
				}
				if _, exists := stated[name]; exists {
					valid = false
					break
				}
				stated[name] = value
			}
			if !valid || len(stated) != 2 {
				continue
			}
			choices := map[string][]string{}
			for _, name := range names {
				vs := []string{guard.values[name]}
				if stated[name] != vs[0] {
					vs = append(vs, stated[name])
				}
				other := guard.values[name] + "#other-equality-class"
				for other == guard.values[name] || other == stated[name] {
					other += "#"
				}
				choices[name] = append(vs, other)
			}
			found := false
			for _, a := range choices[names[0]] {
				for _, b := range choices[names[1]] {
					sourceOne := (a == guard.values[names[0]]) != (b == guard.values[names[1]])
					statedOne := (a == stated[names[0]]) != (b == stated[names[1]])
					if sourceOne == statedOne {
						continue
					}
					out = append(out, IdentityReferenceWitness201{Actor: "HOST_SOURCE_VERIFIER", Version: "source-identity-reference/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Evidence: guard.evidence, Field: field.name, Start: clauseRange[0], End: clauseRange[1], Claim: clause, SourceValues: guard.values, StatedValues: stated, WitnessValues: map[string]string{names[0]: a, names[1]: b}, SourceExactlyOne: sourceOne, StatedExactlyOne: statedOne, Scope: "Successful SDK reads, source-literal matching classes only. The stated exactly-one reference classification differs from exactly-one matching the actual source literals. This is a conditional identity-subformula witness, not proof of the entire precondition, permitted/forbidden caller, external all/any authorization policy, authenticated caller existence, exploit, routing, SDK effects or ledger state. A chosen adversarial sample must be explicitly labeled, not substituted for the configured matching reference."})
					found = true
					break
				}
				if found {
					break
				}
			}
		}
	}
	return out
}

func identityReferenceFieldFailures201(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	seen := map[string]bool{}
	for _, w := range identityReferenceWitnesses201(s, f, basis) {
		if seen[w.Field] {
			continue
		}
		seen[w.Field] = true
		text := f.Preconditions
		if w.Field == "basis" {
			text = basis
		}
		out = append(out, RepairFieldFailure{w.Field, "SOURCE_IDENTITY_EXACTLY_ONE_REFERENCE_MISMATCH", text})
	}
	return out
}

func identityBooleanEquivalence201(s Snapshot, f Finding) *IdentityBooleanEquivalence201 {
	if !identityReferenceEnabled201(s) {
		return nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok || len(guard.values) != 2 {
		return nil
	}
	names := []string{}
	for name := range guard.values {
		names = append(names, name)
	}
	sort.Strings(names)
	a, b := names[0], names[1]
	left := a + "!=" + strconv.Quote(guard.values[a]) + " || " + b + "!=" + strconv.Quote(guard.values[b])
	right := "!(" + a + "==" + strconv.Quote(guard.values[a]) + " && " + b + "==" + strconv.Quote(guard.values[b]) + ")"
	facts := &IdentityBooleanEquivalence201{Actor: "HOST_SOURCE_VERIFIER", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Evidence: guard.evidence, Left: left, Right: right, Scope: "For the SAME FULL source literals these two expressions are equivalent in all4 identity-match classes. Their BOTH-matching class is not rejected; switching expression form does not fix abbreviated literals. This does not infer business all/any intent, nor legitimize single-matching identities merely because the ORIGINAL guard admitted them. Read the actual declared requirement separately, preserve SDK errors and reject before writes; complete advice/basis and patches remain unapproved."}
	for _, x := range []bool{true, false} {
		for _, y := range []bool{true, false} {
			facts.Cases = append(facts.Cases, IdentityBooleanCase201{map[string]bool{a: x, b: y}, !x || !y, !(x && y)})
		}
	}
	if s.effectiveConditions241 {
		facts.ExpressionRole241 = "SYNTHETIC_REPLACEMENTS_ONLY_NOT_ORIGINAL_GUARD"
		facts.OriginalSourceRoles241 = identityRoles241(s, f)
	}
	return facts
}
