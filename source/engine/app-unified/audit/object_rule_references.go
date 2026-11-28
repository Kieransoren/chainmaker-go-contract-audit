package audit

import (
	"fmt"
	"sort"
)

type objectRuleReferenceKey struct{}

type objectDiscoveryOutput struct {
	Findings        []ModelFinding `json:"findings"`
	ExistingRuleIDs []string       `json:"existing_rule_ids,omitempty"`
}

const objectDiscoveryReferenceInstructions = " Use findings exclusively for newly identified risks. To acknowledge an already supplied, source-bound role finding, put its exact finding_id in existing_rule_ids and do not repeat its text or quote. A reference adds no new finding and is not a review decision. If you identify only a supplied role finding, return findings as an empty array and cite the existing ID separately. Check alternative paths for new findings with their own unique citations."

func objectDiscoveryRuleIDs(scanned ScanResult, source Snapshot) []string {
	var ids []string
	for id, f := range objectRoleFindings(scanned) {
		if ValidateEvidence(source, f.Evidence) == nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > 20 {
		return nil
	}
	return ids
}

func (s *unifiedSession) recordDiscoveryRuleReferences(refs []string) {
	if len(refs) == 0 {
		return
	}
	if err := s.validateDiscoveryRuleReferences(refs); err != nil {
		s.partial = true
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_RULE_REFERENCE_UNBOUND", err.Error()})
		return
	}
	for _, id := range refs {
		s.r.Diagnostics = append(s.r.Diagnostics, Diagnostic{"discovery", "MODEL_EXISTING_RULE_REFERENCED", id})
	}
}

func (s *unifiedSession) validateDiscoveryRuleReferences(refs []string) error {
	if s.r.RulesetVersion != RuleVersion || s.packageContext ||
		s.q.Model.ProviderLabel != "ollama-local" || s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		return fmt.Errorf("existing rule IDs unavailable for this source audit")
	}
	eligible := objectDiscoveryRuleIDs(s.scan, s.source)
	if len(refs) > len(eligible) {
		return fmt.Errorf("too many existing rule references")
	}
	seen := make(map[string]bool, len(refs))
	for _, id := range refs {
		index := sort.SearchStrings(eligible, id)
		if index == len(eligible) || eligible[index] != id || seen[id] {
			return fmt.Errorf("unknown or duplicate existing rule reference")
		}
		seen[id] = true
	}
	return nil
}
