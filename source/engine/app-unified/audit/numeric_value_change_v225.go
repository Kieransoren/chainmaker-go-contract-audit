package audit

import "strings"

// Keep old prompt bytes available for original224 replay. New vocabulary proves
// an admitted arithmetic value change, never SDK success or business impact.
const numericClaimPolicy224 = `For every required_claim_facts ID on an accepted/revised CM-G05, provide at least one {fact_id,kind:"numeric_bypass",input:"decimal",parse_succeeds:true,converted:"decimal",passes_guards:true}. It must pass source guards while the ORIGINAL parsed value is outside that trace range. Rejected inputs cannot be bypasses.`

const numericClaimPolicy225 = `For every required_claim_facts ID on an accepted/revised CM-G05, provide a source-recomputed claim with explicit fact_id,input:"decimal",parse_succeeds:true,converted:"decimal",passes_guards:true. Choose kind:"numeric_bypass" ONLY when the ORIGINAL parsed value is outside that trace range yet passes its source guards. Choose the DISTINCT kind:"numeric_value_change" ONLY when the ORIGINAL parsed value is inside that range, passes source guards, and its converted signed integer differs from the original integer. Unchanged values, rejected inputs and parse failures prove neither. An admitted-value change is not a range bypass. This proves narrow arithmetic only, not that the changed value reaches storage/response, SDK success, exploitability or an entire recommendation.`

const numericClaimRequirement225 = `must emit numeric_bypass for an original parsed value OUTSIDE the trace range that passes source guards; OR numeric_value_change for an original parsed value INSIDE the trace range that passes guards and converts to a different signed integer; both require explicit input/parse_succeeds/converted/passes_guards fields and source recomputation`

func numericValueChangePrompt225(s Snapshot, prompt string) string {
	if !s.numericValueChange225 || len(factsFor(s).Numeric) == 0 {
		return prompt
	}
	if s.sourceContracts233 {
		return strings.Replace(prompt, numericClaimPolicy224, numericClaimProtocol233, 1)
	}
	return strings.Replace(prompt, numericClaimPolicy224, numericClaimPolicy225, 1)
}
