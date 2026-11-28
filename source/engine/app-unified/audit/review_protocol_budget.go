package audit

import (
	"encoding/json"
	"strings"
)

// These base rules may have an exact source span without a security-path effect record.
func isBaseReviewCategory(category string) bool {
	switch category {
	case "CM-G01", "CM-G02", "CM-G03", "CM-G04", "CM-G05":
		return true
	}
	return false
}

// Consider only requests that would otherwise be refused. Leave every source file,
// candidate, policy, SDK description and required claim in the original input.
func fitOptionalReviewProtocols(prompt string, input map[string]interface{}, limit int) (string, bool) {
	if limit <= 0 || len(prompt) <= len(transferFactsContract) {
		return prompt, false
	}
	wire, err := json.Marshal(input)
	if err != nil || len(prompt)+len(wire) <= limit {
		return prompt, false
	}
	shorter := prompt
	if _, hasChecks := input["business_checks"]; !hasChecks && strings.Contains(prompt, noBusinessReviewContract) {
		// The retained noBusinessReviewContract requires empty business decisions.
		businessProtocol := strings.TrimSuffix(strings.TrimPrefix(structuredReviewContract, structuredSourceClaimContract), transferReviewContract)
		shorter = strings.Replace(shorter, businessProtocol, "", 1)
	}
	if reviewHasNoTransferInputs(input) {
		shorter = strings.Replace(shorter, transferFactsContract, "", 1)
		shorter = strings.Replace(shorter, transferReviewContract, " No transfer facts are requested. Omit transfer_claims.", 1)
	}
	if shorter == prompt || len(shorter)+len(wire) > limit {
		return prompt, false
	}
	return shorter, true
}

func reviewHasNoTransferInputs(input map[string]interface{}) bool {
	facts, ok := input["source_facts"].(*SourceFacts)
	if !ok || facts == nil || len(facts.Transfers) != 0 {
		return false
	}
	for key := range input {
		if strings.Contains(key, "transfer") {
			return false
		}
	}
	candidates, ok := input["candidates"].([]map[string]interface{})
	if !ok || len(candidates) == 0 {
		return false
	}
	for _, candidate := range candidates {
		required, ok := candidate["required_transfer_facts"].([]map[string]string)
		if !ok || len(required) != 0 {
			return false
		}
		for key := range candidate {
			if key != "required_transfer_facts" && strings.Contains(key, "transfer") {
				return false
			}
		}
	}
	return true
}
