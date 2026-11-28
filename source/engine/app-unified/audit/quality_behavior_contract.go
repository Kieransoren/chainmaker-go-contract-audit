package audit

import "strings"

const noBusinessReviewContract = ` No business_checks were supplied for THIS request. Return business_decisions:[] or omit it entirely. Do not create BIZ-R01 items for numeric ranges, caller authorization or general business concerns. Review only the supplied candidate IDs in decisions; numeric ranges remain CM-G05, declared access remains CM-G06. `

func qualityReviewPrompt(hasBusiness bool) string {
	if hasBusiness {
		return reviewContract
	}
	return reviewContract + noBusinessReviewContract
}

const securityReviewClaimContract = ` Review the supplied CM-G06 and CM-G07 candidates with their source paths, SDK identity and business policy. Return claims:[] and omit transfer_claims for each decision. Give the source basis and only include a patch when revising a field. The host still checks evidence and decision fields. `

func qualityReviewPromptForCandidates(hasBusiness, hasTransferTopics bool, candidates []CandidateRecord) string {
	prompt := qualityReviewPrompt(hasBusiness)
	if len(candidates) == 0 {
		return prompt
	}
	for _, candidate := range candidates {
		if candidate.Draft.Category != "CM-G06" && candidate.Draft.Category != "CM-G07" {
			return prompt
		}
	}
	// Security categories do not have candidate-bound numeric, order or transfer claim IDs.
	prompt = strings.Replace(prompt, structuredSourceClaimContract, securityReviewClaimContract, 1)
	if !hasTransferTopics {
		prompt = strings.Replace(prompt, transferFactsContract, "", 1)
		prompt = strings.Replace(prompt, transferReviewContract, "", 1)
	}
	return prompt
}

const adviceBehaviorContract = ` Advice quality is part of the decision, not an optional improvement. Identify the declared business behavior in the supplied source/policy before proposing a fix. If it says persist this transaction's value unchanged, the PRIMARY repair must restore the current input unchanged (checked numeric normalization is allowed where expressly specified). For local-time, environment-prefix or VM-history defects under that contract, remove that data from the persisted/returned value. Do not substitute new timestamp/region/prefix parameters, consensus time, or ledger history: those change the declared behavior even if deterministic. Discuss such redesigns only after clearly giving the behavior-preserving primary repair and explicitly stating separate business approval is required. Preserve checked SDK read/write and caller-identity failures and reject before state calls where required. For a numeric overflow repair MaxInt-amount is safe only after amount has been validated nonnegative; do not casually substitute unsigned math/bits for signed arithmetic. Negative transfers can reverse balance movement without creating total supply: specify the insufficient-balance check and state-read/write success conditions, avoid claiming minting without a conservation counterexample. A reason/basis that concludes no business impact, log-only permitted use, or a category exclusion must produce withdraw, never accept/revise. In review, revise an advice-only mistake even if category/reason is correct; do not accept all fields because the category is correct. `

const businessCauseContract = ` For each business decision, additionally return cause_ids:[exact source_causes.cause_id values] and repair_actions:[the distinct required_repair_action values]. A candidate_violation must cite EVERY cause and its aligned repair; no foreign/duplicate IDs or substitute repair actions. source_consistent has empty cause_ids/repair_actions. Unsupported flow must stay unresolved. For EMPTY_MARKER_WRITE, explain that writing an empty marker fails the nonempty duplicate test and primarily write a nonempty marker (preserving read/write errors). Do not blame current-vs-committed GetState visibility; an existence API is not a proven substitute without target empty-value semantics. Explain the actual cause rather than copying the overall source_status. Correct IDs/actions do not make arbitrary prose or patches verified. `
