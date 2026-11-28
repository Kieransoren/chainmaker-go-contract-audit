package audit

import (
	"bytes"
	"fmt"
	"sort"
)

const localReturnWitness = "LOCAL_RETURN_DEPENDENCE_WITNESS"
const localReturnIndependent = "LOCAL_RETURN_INDEPENDENT_OF_ENTRY_GLOBALS"
const localReturnNoWitness = "NO_RETURN_WITNESS_IN_FINITE_DOMAIN"

type LocalStringObservation struct {
	Input        string            `json:"input"`
	EntryGlobals map[string]string `json:"assumed_entry_globals"`
	PathIndex    int               `json:"satisfied_path_index"`
	Returned     string            `json:"symbolically_computed_return"`
}
type LocalStringDependence struct {
	Policy          string                  `json:"policy"`
	ProofSHA        string                  `json:"local_path_proof_sha256"`
	Status          string                  `json:"status"`
	Reason          string                  `json:"reason"`
	Globals         []string                `json:"entry_global_symbols"`
	Domain          []string                `json:"finite_global_value_domain,omitempty"`
	Inputs          []string                `json:"finite_inputs,omitempty"`
	DomainTruncated bool                    `json:"domain_truncated,omitempty"`
	CheckedStates   int                     `json:"checked_symbolic_states"`
	First           *LocalStringObservation `json:"first,omitempty"`
	Second          *LocalStringObservation `json:"second,omitempty"`
	Scope           string                  `json:"scope"`
}

func localExprHasEntry(x LocalStringExpr) bool {
	for _, a := range x {
		if a.Kind == "entry_global" {
			return true
		}
	}
	return false
}
func normalizeLocalExpr(x LocalStringExpr) LocalStringExpr {
	out := LocalStringExpr{}
	for _, a := range x {
		if a.Kind == "literal" && a.Value == "" {
			continue
		}
		if len(out) > 0 && a.Kind == "literal" && out[len(out)-1].Kind == "literal" {
			out[len(out)-1].Value += a.Value
		} else {
			out = append(out, a)
		}
	}
	return out
}
func evalLocalStringExpr(x LocalStringExpr, input string, entry map[string]string) (string, bool) {
	out := ""
	for _, a := range x {
		switch a.Kind {
		case "literal":
			out += a.Value
		case "input":
			out += input
		case "entry_global":
			v, ok := entry[a.Value]
			if !ok {
				return "", false
			}
			out += v
		default:
			return "", false
		}
		if len(out) > 65536 {
			return "", false
		}
	}
	return out, true
}

func observeLocalString(p *LocalStringProof, input string, entry map[string]string) (*LocalStringObservation, bool) {
	var found *LocalStringObservation
	for i, path := range p.Paths {
		matches := true
		for _, c := range path.Conditions {
			a, ok := evalLocalStringExpr(c.Left, input, entry)
			if !ok {
				return nil, false
			}
			b, ok := evalLocalStringExpr(c.Right, input, entry)
			if !ok {
				return nil, false
			}
			switch c.Operator {
			case "==":
				matches = matches && a == b
			case "!=":
				matches = matches && a != b
			default:
				return nil, false
			}
		}
		if !matches {
			continue
		}
		if found != nil {
			return nil, false
		}
		value, ok := evalLocalStringExpr(path.Returned, input, entry)
		if !ok {
			return nil, false
		}
		globals := map[string]string{}
		for k, v := range entry {
			globals[k] = v
		}
		found = &LocalStringObservation{Input: input, EntryGlobals: globals, PathIndex: i, Returned: value}
	}
	return found, found != nil
}

// This is a local-source relation, never a vulnerability classifier. A concrete
// pair proves existential return dependence under explicit entry assumptions.
// Bounded search failure never establishes independence or contract safety.
func analyzeLocalStringDependence(p *LocalStringProof) *LocalStringDependence {
	r := &LocalStringDependence{Policy: "finite-local-return-dependence/1.0", ProofSHA: Hash(JSON(p)), Status: localReturnNoWitness, Scope: "Only the local normal-return expression under no interleaving/resource failure. Entry states are assumptions, not deployed reachable states. No business/SDK/ledger/category or whole-contract safety proof; finite search absence is inconclusive."}
	if len(p.Paths) == 0 {
		r.Status = "UNRESOLVED_EMPTY_PATHS"
		return r
	}
	freeGuardsAndReturns, identicalReturn := true, true
	canonical := normalizeLocalExpr(p.Paths[0].Returned)
	for _, path := range p.Paths {
		freeGuardsAndReturns = freeGuardsAndReturns && !localExprHasEntry(path.Returned)
		identicalReturn = identicalReturn && !localExprHasEntry(path.Returned) && bytes.Equal(JSON(canonical), JSON(normalizeLocalExpr(path.Returned)))
		for _, c := range path.Conditions {
			freeGuardsAndReturns = freeGuardsAndReturns && !localExprHasEntry(c.Left) && !localExprHasEntry(c.Right)
		}
	}
	if freeGuardsAndReturns || identicalReturn {
		r.Status = localReturnIndependent
		if freeGuardsAndReturns {
			r.Reason = "Every represented guard and return expression is free of entry-global symbols."
		} else {
			r.Reason = "Every represented return is the same normalized entry-global-free string expression, even if guards read globals."
		}
		return r
	}
	keys := map[string]bool{}
	values := []string{"", "A", "B"}
	seen := map[string]bool{"": true, "A": true, "B": true}
	add := func(v string) {
		if seen[v] {
			return
		}
		seen[v] = true
		if len(values) >= 6 || len(v) > 64 {
			r.DomainTruncated = true
			return
		}
		values = append(values, v)
	}
	visit := func(expr LocalStringExpr) {
		constant := ""
		literalOnly := true
		for _, a := range expr {
			if a.Kind == "entry_global" {
				keys[a.Value] = true
			}
			if a.Kind == "literal" {
				constant += a.Value
			} else {
				literalOnly = false
			}
		}
		if literalOnly {
			add(constant)
		}
		for _, a := range expr {
			if a.Kind == "literal" {
				add(a.Value)
			}
		}
	}
	// Prioritize literals used in branch predicates before payload delimiters.
	for _, path := range p.Paths {
		for _, c := range path.Conditions {
			visit(c.Left)
			visit(c.Right)
		}
	}
	for _, path := range p.Paths {
		visit(path.Returned)
		for _, op := range path.Operations {
			visit(op.Value)
		}
	}
	for k := range keys {
		r.Globals = append(r.Globals, k)
	}
	sort.Strings(r.Globals)
	if len(r.Globals) > 2 {
		r.Status = "UNRESOLVED_GLOBAL_LIMIT"
		r.Reason = "Finite witness search supports at most two entry-global symbols."
		return r
	}
	r.Domain = values
	r.Inputs = []string{"B"}
	for _, v := range values {
		if v != "B" {
			r.Inputs = append(r.Inputs, v)
		}
	}
	for _, input := range r.Inputs {
		var first *LocalStringObservation
		entry := map[string]string{}
		var search func(int) bool
		search = func(at int) bool {
			if at < len(r.Globals) {
				for _, v := range values {
					entry[r.Globals[at]] = v
					if search(at + 1) {
						return true
					}
				}
				return false
			}
			r.CheckedStates++
			observation, ok := observeLocalString(p, input, entry)
			if !ok {
				r.Status = "UNRESOLVED_PATH_EVALUATION"
				return true
			}
			if first == nil {
				first = observation
				return false
			}
			if first.Returned != observation.Returned {
				r.Status = localReturnWitness
				r.First = first
				r.Second = observation
				r.Reason = "Same input and two satisfying symbolic entry assignments produce different local return values."
				return true
			}
			return false
		}
		if search(0) {
			return r
		}
	}
	r.Reason = "No differing returns found in the recorded finite domain; absence is not an independence or safety proof."
	return r
}

func VerifyLocalStringDependence(s Snapshot, f Finding, claim *LocalStringDependence) error {
	p := sourceLocalStringProof(s, f)
	if p == nil || claim == nil || !bytes.Equal(JSON(p.Dependence), JSON(claim)) {
		return fmt.Errorf("LOCAL_STRING_DEPENDENCE_BINDING_INVALID")
	}
	return nil
}

func VerifyLocalStringProof(s Snapshot, f Finding, claim *LocalStringProof) error {
	p := sourceLocalStringProof(s, f)
	if p == nil || claim == nil {
		return fmt.Errorf("LOCAL_STRING_PROOF_BINDING_INVALID")
	}
	// Historical 1.0 records had no dependence result. Reconstruct that exact
	// representation; never silently grant them the new witness capability.
	if claim.Policy == "bounded-local-string-symbolic-paths/1.0" {
		p.Policy = claim.Policy
		p.Dependence = nil
		p.ID = ""
		p.ID = "ls_" + Hash(JSON(p))
	}
	if !bytes.Equal(JSON(p), JSON(claim)) {
		return fmt.Errorf("LOCAL_STRING_PROOF_BINDING_INVALID")
	}
	return nil
}
func hasLocalStringReportProofs(q *QualityReport) bool {
	if q == nil {
		return false
	}
	for _, c := range q.Candidates {
		if c.LocalStringProof != nil {
			return true
		}
	}
	return false
}
func validateLocalStringReportProofs(s Snapshot, r Report) error {
	if r.Quality == nil {
		return nil
	}
	if hasLocalStringReportProofs(r.Quality) && s.Digest != r.SourceDigest {
		return fmt.Errorf("LOCAL_STRING_PROOF_REPORT_SOURCE_MISMATCH")
	}
	for _, c := range r.Quality.Candidates {
		if c.LocalStringProof != nil {
			if err := VerifyLocalStringProof(s, c.Draft, c.LocalStringProof); err != nil {
				return err
			}
		}
	}
	return nil
}
