package audit

import "context"

const packageReviewInstructions = ` Return only decisions. Match each supplied candidate_id once. Put any changes to reason, preconditions and suggestion only inside patch for revise. Use reason for the observed source operation and its consequence, preconditions for the conditions that let that consequence occur, and suggestion for the defensive change. Before asserting a state effect, check all earlier returns and the next guard. Preserve existing rejection paths and SDK error handling. Keep the basis tied to the cited operation and the relevant branch. If the source path or declared policy is incomplete, use unresolved.`

// Use the existing strict path grammar only when this packet needs decisions
// and prose. A richer packet stays on the existing review protocol.
func packagePlainReviewIDs(input map[string]interface{}, q *QualityReport) []string {
	if q == nil || len(q.BusinessChecks)+len(q.TransferTopics)+len(q.SourceReturns) != 0 || !reviewHasNoTransferInputs(input) {
		return nil
	}
	for key := range input {
		switch key {
		case "business_policy", "candidates", "category_policy_mapping", "enabled_categories", "files",
			"host_effect_scope_contract", "host_authority_observations", "local_call_bindings", "local_context_coverage",
			"sdk_reference", "sdk_success_path_obligations", "sdk_success_paths", "source_facts", "source_observations":
		default:
			return nil
		}
	}
	rows, _ := input["candidates"].([]map[string]interface{})
	if len(rows) == 0 || len(rows) > 8 {
		return nil
	}
	ids := make([]string, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		for key := range row {
			switch key {
			case "candidate_id", "checks", "finding", "host_effect_scope", "host_security_paths", "required_claim_facts", "required_transfer_facts":
			default:
				return nil
			}
		}
		id, _ := row["candidate_id"].(string)
		claims, declared := row["required_claim_facts"].([]map[string]string)
		if id == "" || seen[id] || !declared || len(claims) != 0 {
			return nil
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

func (s *unifiedSession) packageReviewProtocol(ctx context.Context, stage, prompt string, data, out interface{}, limit int) (context.Context, string) {
	if stage != "candidate_review" || !s.packageContext || !s.q.Model.PackageAnchors || s.q.Model.ProviderLabel != "ollama-local" ||
		s.q.DisableDiscoveryEvidenceBindingForEvaluation {
		return ctx, prompt
	}
	input, ok := data.(map[string]interface{})
	_, reply := out.(*ReviewOutput)
	if !ok || !reply {
		return ctx, prompt
	}
	ids := packagePlainReviewIDs(input, s.r.Quality)
	if len(ids) == 0 {
		return ctx, prompt
	}
	if longer := prompt + packageReviewInstructions; packageContextFits(longer, input, limit) {
		prompt = longer
	}
	return context.WithValue(ctx, pathResponseFormatKey{}, ids), prompt
}
