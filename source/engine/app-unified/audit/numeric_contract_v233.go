package audit

import "strconv"

const numericClaimProtocol233 = `Numeric claim variants have DISJOINT exact keys. accept/revise: {fact_id,kind:"numeric_bypass"|"numeric_value_change",input,parse_succeeds:true,converted,passes_guards:true}; bypass requires original outside source bounds, value_change requires original inside bounds and changed signed value. withdraw safe narrowing: ONLY {fact_id,kind:"safe_narrowing_range"}; NEVER input,parse_succeeds,converted,passes_guards or assignment_before_state_call on that variant. The source interval proof concerns this conversion, not all code: a before-cast admitted interval fitting the signed target preserves every admitted value. Rejected inputs and unchanged values cannot prove a risk. Use unresolved when the source cannot support a decision. The supplied numeric_claim_contracts233 contains exact templates and source-recomputed witness examples; do not mix variants.`

// Mathematical interval certificates supplement existing facts; they are not
// audit labels, deployed behavior, SDK-success or source-execution observations.
func numericIntervalProofs233(s Snapshot) []map[string]interface{} {
	if !s.sourceContracts233 || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	out := []map[string]interface{}{}
	for _, n := range factsFor(s).Numeric {
		if (n.Bits != 8 && n.Bits != 16 && n.Bits != 32) || ValidateEvidence(s, n.Evidence) != nil || n.ID != factID(s, "numeric", n.Evidence) {
			continue
		}
		lo := -(int64(1) << uint(n.Bits-1))
		hi := (int64(1) << uint(n.Bits-1)) - 1
		out = append(out, map[string]interface{}{"policy": "source-numeric-interval/1.0", "actor": "HOST_SOURCE_ARITHMETIC", "source_digest": s.Digest, "fact_id": n.ID, "source_evidence_sha256": Hash(JSON(n.Evidence)), "original_min": n.Min, "original_max": n.Max, "parse_signed_bits": n.ParseBits, "narrow_signed_bits": n.Bits, "target_min": lo, "target_max": hi, "guard_before_narrow": n.RangeBeforeNarrow, "entire_admitted_interval_fits_target": n.RangeBeforeNarrow && n.Min >= lo && n.Max <= hi, "scope": "This conversion only. false means not proved, not all inputs change. No SDK success, routing, full-program safety, source execution or patch approval."})
	}
	return out
}

func numericClaimContracts233(s Snapshot, c CandidateRecord) []map[string]interface{} {
	if !s.sourceContracts233 || c.Draft.Category != "CM-G05" || ValidateEvidence(s, c.Draft.Evidence) != nil || Hash(JSON(s.Manifest)) != s.Digest {
		return nil
	}
	out := []map[string]interface{}{}
	for _, n := range factsFor(s).Numeric {
		if !factOverlaps(n.Evidence, c.Draft.Evidence) || ValidateEvidence(s, n.Evidence) != nil {
			continue
		}
		witnesses := []EvidenceClaim{}
		kinds := map[string]bool{}
		for _, sample := range n.Cases {
			actual := n.evaluate(sample.Input)
			v, e := strconv.ParseInt(sample.Input, 10, n.ParseBits)
			if e != nil || !actual.Parsed || !actual.Passes {
				continue
			}
			kind := "numeric_bypass"
			if v >= n.Min && v <= n.Max {
				if actual.Converted == strconv.FormatInt(v, 10) {
					continue
				}
				kind = "numeric_value_change"
			}
			if kinds[kind] {
				continue
			}
			kinds[kind] = true
			yes := true
			witnesses = append(witnesses, EvidenceClaim{FactID: n.ID, Kind: kind, Input: sample.Input, Parsed: &yes, Converted: actual.Converted, Passes: &yes})
		}
		out = append(out, map[string]interface{}{"policy": "numeric-disjoint-claim-shapes/1.0", "candidate_id": c.ID, "source_digest": s.Digest, "fact_id": n.ID, "withdraw_safe_exact_template": EvidenceClaim{FactID: n.ID, Kind: "safe_narrowing_range"}, "withdraw_safe_exact_keys": []string{"fact_id", "kind"}, "arithmetic_witness_exact_keys": []string{"fact_id", "kind", "input", "parse_succeeds", "converted", "passes_guards"}, "source_recomputed_risk_examples": witnesses, "scope": "Examples prove their named conversion fact only; an empty example list is not a whole-finding verdict. The original strict verifier remains authoritative; never add numeric witness fields to the safe-range variant."})
	}
	return out
}
