package audit

import (
	"encoding/json"
	"fmt"
)

const businessRepairIdentifierPolicy228 = "source-business-repair-identifiers/1.0"
const businessRepairIdentifierPrompt228 = ` OUTPUT IDENTIFIER NAMESPACES: For each check_id copy business_repair_identifier_plan228.items[].copy_exact_identifiers into evidence_ids, cause_ids and repair_actions EXACTLY, including empty arrays []. prose_quality_diagnostic_codes and initial_validation_diagnostics_not_output_ids are feedback about TEXT, NEVER source cause IDs/actions. For source_consistent/no source causes, cause_ids:[] and repair_actions:[] remain empty. A BUSINESS_ diagnostic, field name or Chinese editing instruction MUST NOT enter these arrays. Correct prose independently. The identifier plan is recomputed from pinned source, not prior model output. Existing source/evidence/prose checks remain mandatory; no post-generation identifier cleanup or automatic approval.`

type BusinessRepairOutputIdentifiers228 struct {
	EvidenceIDs   []string `json:"evidence_ids"`
	CauseIDs      []string `json:"cause_ids"`
	RepairActions []string `json:"repair_actions"`
}
type BusinessRepairIdentifierItem228 struct {
	CheckID                     string                             `json:"check_id"`
	SourceSupportedDisposition  string                             `json:"source_supported_disposition"`
	CopyExactIdentifiers        BusinessRepairOutputIdentifiers228 `json:"copy_exact_identifiers"`
	ProseQualityDiagnosticCodes []string                           `json:"prose_quality_diagnostic_codes"`
}
type BusinessRepairIdentifierPlan228 struct {
	Policy       string                            `json:"policy"`
	SourceDigest string                            `json:"source_digest"`
	Items        []BusinessRepairIdentifierItem228 `json:"items"`
}

// Source IDs/actions are recomputed; feedback cannot mint identifiers, even when the required source arrays are empty.
func businessRepairIdentifierPlan228(s Snapshot, original, checked []BusinessCheck, selected map[string]bool) (*BusinessRepairIdentifierPlan228, error) {
	if !s.businessRepairNamespace228 || !sourceFixPins217(s) || Hash(JSON(s.Manifest)) != s.Digest || len(selected) == 0 || len(selected) > 16 {
		return nil, fmt.Errorf("IDENTIFIER_SOURCE_NOT_BOUND")
	}
	declared := Policy{}
	policyFound := false
	for _, file := range s.Manifest.Files {
		if file.Path == "audit-policy.json" {
			if json.Unmarshal(file.Data, &declared) != nil {
				return nil, fmt.Errorf("IDENTIFIER_SOURCE_POLICY_INVALID")
			}
			policyFound = true
		}
	}
	if !policyFound || string(JSON(declared.Replays)) != string(JSON(s.Policy.Replays)) {
		return nil, fmt.Errorf("IDENTIFIER_SOURCE_POLICY_NOT_BOUND")
	}
	actual := map[string]BusinessCheck{}
	for _, c := range checkReplayRequirements(s) {
		actual[c.ID] = c
	}
	validations := map[string]BusinessCheck{}
	for _, c := range checked {
		if _, exists := validations[c.ID]; exists {
			return nil, fmt.Errorf("IDENTIFIER_DUPLICATE_VALIDATION")
		}
		validations[c.ID] = c
	}
	plan := &BusinessRepairIdentifierPlan228{Policy: businessRepairIdentifierPolicy228, SourceDigest: s.Digest, Items: []BusinessRepairIdentifierItem228{}}
	seen := map[string]bool{}
	for _, supplied := range original {
		if !selected[supplied.ID] {
			continue
		}
		canonical, exists := actual[supplied.ID]
		if !exists || seen[supplied.ID] || canonical.SourceStatus == "UNSUPPORTED_FLOW" || canonical.ToolVersion != supplied.ToolVersion || canonical.SourceStatus != supplied.SourceStatus || canonical.Requirement != supplied.Requirement || string(JSON(canonical.Causes)) != string(JSON(supplied.Causes)) || string(JSON(canonical.Evidence)) != string(JSON(supplied.Evidence)) {
			return nil, fmt.Errorf("IDENTIFIER_SOURCE_CHECK_NOT_BOUND")
		}
		checkedItem, exists := validations[supplied.ID]
		if !exists || checkedItem.Proposal == nil {
			return nil, fmt.Errorf("IDENTIFIER_FIELD_FEEDBACK_MISSING")
		}
		witnesses, _ := businessQualityChecks227(s, canonical, *checkedItem.Proposal)
		if len(witnesses) == 0 || string(JSON(witnesses)) != string(JSON(checkedItem.QualityClaims227)) {
			return nil, fmt.Errorf("IDENTIFIER_FIELD_FEEDBACK_NOT_BOUND")
		}
		seen[supplied.ID] = true
		item := BusinessRepairIdentifierItem228{CheckID: supplied.ID, SourceSupportedDisposition: "candidate_violation", CopyExactIdentifiers: BusinessRepairOutputIdentifiers228{EvidenceIDs: []string{supplied.ID}, CauseIDs: []string{}, RepairActions: []string{}}, ProseQualityDiagnosticCodes: []string{}}
		if canonical.SourceStatus == "GUARD_AND_MARKER_PRESENT" {
			item.SourceSupportedDisposition = "source_consistent"
		}
		actions := map[string]bool{}
		for _, cause := range canonical.Causes {
			item.CopyExactIdentifiers.CauseIDs = append(item.CopyExactIdentifiers.CauseIDs, cause.ID)
			if !actions[cause.Repair] {
				actions[cause.Repair] = true
				item.CopyExactIdentifiers.RepairActions = append(item.CopyExactIdentifiers.RepairActions, cause.Repair)
			}
		}
		codes := map[string]bool{}
		for _, w := range witnesses {
			code := w.Code + ":" + w.Field
			if !codes[code] {
				codes[code] = true
				item.ProseQualityDiagnosticCodes = append(item.ProseQualityDiagnosticCodes, code)
			}
		}
		plan.Items = append(plan.Items, item)
	}
	if len(seen) != len(selected) {
		return nil, fmt.Errorf("IDENTIFIER_FOREIGN_SELECTION")
	}
	return plan, nil
}
