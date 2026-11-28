package audit

import (
	"sort"
	"strconv"
	"strings"
)

// A claim proves only the named source fact, not exploitability or a whole patch.
// All IDs bind to the snapshot digest (including the public policy file).
type EvidenceClaim struct {
	FactID    string `json:"fact_id"`
	Kind      string `json:"kind"`
	Input     string `json:"input,omitempty"`
	Parsed    *bool  `json:"parse_succeeds,omitempty"`
	Converted string `json:"converted,omitempty"`
	Passes    *bool  `json:"passes_guards,omitempty"`
	Before    *bool  `json:"assignment_before_state_call,omitempty"`
}

const SourceFactsVersion = "source-facts/1.5.0"

func factID(s Snapshot, kind string, evidence Evidence) string {
	return "f_" + Hash([]byte(SourceFactsVersion + "\x00" + s.Digest + "\x00" + kind + "\x00" + string(JSON(evidence))))[:32]
}
func factOverlaps(a, b Evidence) bool { return a.File == b.File && a.Start < b.End && b.Start < a.End }

func verifyEvidenceClaims(s Snapshot, f Finding, d ReviewDecision) ([]string, string) {
	facts := factsFor(s)
	required := map[string]string{}
	numeric := map[string]NumericTrace{}
	orders := map[string]AssignmentOrder{}
	for _, n := range facts.Numeric {
		if f.Category == "CM-G05" && factOverlaps(n.Evidence, f.Evidence) {
			required[n.ID] = "numeric"
			numeric[n.ID] = n
		}
	}
	for _, o := range facts.Orders {
		if f.Category == "CM-G03" && factOverlaps(o.Evidence, f.Evidence) {
			required[o.ID] = "order"
			orders[o.ID] = o
		}
	}
	if d.Disposition == "unresolved" {
		return nil, "UNRESOLVED"
	}
	if len(d.Claims) > 16 {
		return []string{"CLAIM_LIMIT"}, "UNRESOLVED"
	}
	checks := []string{}
	fulfilled := map[string]bool{}
	seen := map[string]bool{}
	for _, c := range d.Claims {
		key := c.FactID + "/" + c.Kind + "/" + c.Input
		if seen[key] {
			checks = append(checks, "DUPLICATE_EVIDENCE_CLAIM")
			continue
		}
		seen[key] = true
		kind, ok := required[c.FactID]
		if !ok {
			checks = append(checks, "CLAIM_FACT_NOT_BOUND_TO_CANDIDATE")
			continue
		}
		if kind == "order" {
			if c.Kind != "assignment_order" || c.Before == nil || *c.Before != orders[c.FactID].AssignmentBeforeCall || c.Input != "" || c.Parsed != nil || c.Passes != nil || c.Converted != "" {
				checks = append(checks, "ASSIGNMENT_CLAIM_MISMATCH")
				continue
			}
			fulfilled[c.FactID] = true
			continue
		}
		n := numeric[c.FactID]
		if c.Kind == "safe_narrowing_range" {
			low := -(int64(1) << uint(n.Bits-1))
			high := (int64(1) << uint(n.Bits-1)) - 1
			if d.Disposition != "withdraw" || !n.RangeBeforeNarrow || n.Min < low || n.Max > high || c.Input != "" || c.Parsed != nil || c.Passes != nil || c.Before != nil || c.Converted != "" {
				checks = append(checks, "SAFE_NARROWING_CLAIM_UNPROVED")
				continue
			}
			fulfilled[c.FactID] = true
			continue
		}
		valueChange := s.numericValueChange225 && c.Kind == "numeric_value_change"
		if (c.Kind != "numeric_bypass" && c.Kind != "numeric_rejected" && !valueChange) || len(c.Input) == 0 || len(c.Input) > 24 || strings.TrimSpace(c.Input) != c.Input || c.Parsed == nil || c.Passes == nil || c.Before != nil {
			checks = append(checks, "NUMERIC_CLAIM_SCHEMA_INVALID")
			continue
		}
		r := n.evaluate(c.Input)
		if *c.Parsed != r.Parsed || *c.Passes != r.Passes || c.Converted != r.Converted {
			checks = append(checks, "NUMERIC_CLAIM_VALUE_MISMATCH")
			continue
		}
		if c.Kind == "numeric_rejected" {
			if r.Passes {
				checks = append(checks, "REJECTED_CLAIM_PASSES_SOURCE_GUARDS")
			}
			continue
		}
		v, e := strconv.ParseInt(c.Input, 10, n.ParseBits)
		if valueChange {
			if e != nil || !r.Passes || v < n.Min || v > n.Max || r.Converted == strconv.FormatInt(v, 10) || (d.Disposition != "accept" && d.Disposition != "revise") {
				checks = append(checks, "VALUE_CHANGE_CLAIM_NOT_ESTABLISHED")
				continue
			}
			fulfilled[c.FactID] = true
			continue
		}
		if e != nil || !r.Passes || (v >= n.Min && v <= n.Max) || d.Disposition == "withdraw" {
			checks = append(checks, "BYPASS_CLAIM_NOT_ESTABLISHED")
			continue
		}
		fulfilled[c.FactID] = true
	}
	for id := range required {
		if !fulfilled[id] {
			checks = append(checks, "REQUIRED_SOURCE_CLAIM_MISSING:"+id)
		}
	}
	sort.Strings(checks)
	if len(checks) > 0 {
		return checks, "UNRESOLVED"
	}
	if len(required) == 0 {
		return nil, "NOT_APPLICABLE"
	}
	return nil, "VERIFIED_WITHIN_SOURCE_SCOPE"
}

func requiredClaimFacts(s Snapshot, f Finding) []map[string]string {
	out := []map[string]string{}
	facts := factsFor(s)
	if f.Category == "CM-G05" {
		for _, n := range facts.Numeric {
			if factOverlaps(n.Evidence, f.Evidence) {
				accept := "must emit numeric_bypass with explicit parsed/converted/passes fields"
				if s.numericValueChange225 {
					accept = numericClaimRequirement225
				}
				out = append(out, map[string]string{"fact_id": n.ID, "source_kind": "numeric", "on_accept_or_revise": accept, "on_withdraw": "must emit {fact_id: this ID, kind: safe_narrowing_range} when original guard precedes narrowing and fits target; otherwise unresolved"})
			}
		}
	}
	if f.Category == "CM-G03" {
		for _, o := range facts.Orders {
			if factOverlaps(o.Evidence, f.Evidence) {
				out = append(out, map[string]string{"fact_id": o.ID, "source_kind": "assignment_order", "on_accept_revise_or_withdraw": "must emit assignment_order with explicit assignment_before_state_call boolean"})
			}
		}
	}
	return out
}
