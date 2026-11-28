package audit

import (
	"context"
	"fmt"
)

type pathResponseFormatKey struct{}

const declaredAccessDiscoveryInstructions = " For a declared access policy, connect the caller or role, the required check, and the protected operation before reporting CM-G06. Read the actual helper and the next error branch. GetSenderAddr returns an address and an error; CallContract returns a response with Status. An error-handling concern alone does not establish missing authorization. An empty findings array is valid when the source supports no new candidate."

const pathDecisionInstructions = " These decisions review the supplied source paths. Return exactly one decision per supplied candidate_id. Use a Chinese basis citing the entry, operation and source order. CM-G07 reviews a conditional source observation: keep runtime visibility and re-entry as explicit premises. Check reason, preconditions and suggestion separately. For accept, withdraw or unresolved, supply only candidate_id, disposition and basis. For revise, include a patch containing just the corrected fields; put the source explanation in reason and the corrective action in suggestion. This batch has no required typed fact claims. Keep the access predicate in the declared policy and the source's failure handling."

// An unknown input shape retains the full protocol: other stages can require
// business/transfer decisions, typed facts, or source-bound field references.
func plainPathReviewIDs(input map[string]interface{}) ([]string, bool) {
	for key := range input {
		switch key {
		case "business_policy", "candidates", "category_policy_mapping", "enabled_categories", "files",
			"host_effect_scope_contract", "sdk_reference", "sdk_success_path_obligations",
			"sdk_success_paths", "source_facts", "source_observations":
		default:
			return nil, false
		}
	}
	rows, ok := input["candidates"].([]map[string]interface{})
	if !ok || len(rows) == 0 || len(rows) > 40 || !reviewHasNoTransferInputs(input) {
		return nil, false
	}
	ids := make([]string, 0, len(rows))
	hasOrder := false
	for index, row := range rows {
		for key := range row {
			switch key {
			case "candidate_id", "finding", "checks", "host_effect_scope", "host_security_paths", "required_claim_facts", "required_transfer_facts":
			default:
				return nil, false
			}
		}
		id, _ := row["candidate_id"].(string)
		f, ok := row["finding"].(Finding)
		claims, declared := row["required_claim_facts"].([]map[string]string)
		paths, _ := row["host_security_paths"].([]SecurityPath)
		if id != fmt.Sprintf("candidate-%04d", index+1) || !ok || f.ID == "" || f.Origin != "RULE" ||
			(f.Category != "CM-G06" && f.Category != "CM-G07") || !declared || len(claims) != 0 || len(paths) == 0 {
			return nil, false
		}
		for _, p := range paths {
			if p.FindingID != f.ID || p.Category != f.Category || p.Entry == "" || len(p.Effects) == 0 || len(p.Route) == 0 {
				return nil, false
			}
		}
		ids = append(ids, id)
		hasOrder = hasOrder || f.Category == "CM-G07"
	}
	return ids, hasOrder
}

// The grammar controls field names and the shape of a decision. The host still
// binds each ID exactly once and independently checks the patch and evidence.
func pathResponseFormat(ctx context.Context) interface{} {
	if categories, ok := ctx.Value(objectDiscoveryFormatKey{}).([]string); ok && len(categories) > 0 {
                ids, _ := ctx.Value(objectRuleReferenceKey{}).([]string)
		return objectDiscoveryFormat(categories, ids...)
            }
            ids, _ := ctx.Value(pathResponseFormatKey{}).([]string)
	if len(ids) == 0 {
		return map[string]string{"type": "json_object"}
	}
	type schema = map[string]interface{}
	text := schema{"type": "string", "minLength": 1}
	object := func(props schema, required ...string) schema {
		s := schema{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			s["required"] = required
		}
		return s
	}
	common := func(dispositions ...string) schema {
		return schema{"candidate_id": schema{"type": "string", "enum": ids},
			"disposition": schema{"type": "string", "enum": dispositions}, "basis": text}
	}
	plain := object(common("accept", "withdraw", "unresolved"), "candidate_id", "disposition", "basis")
	revision := common("revise")
	revision["patch"] = object(schema{"reason": text, "preconditions": text, "suggestion": text})
	patched := object(revision, "candidate_id", "disposition", "basis", "patch")
	decisions := schema{"type": "array", "minItems": len(ids), "maxItems": len(ids), "items": schema{"oneOf": []schema{plain, patched}}}
	return schema{"type": "json_schema", "json_schema": schema{"name": "chainmaker_path_review",
		"strict": true, "schema": object(schema{"decisions": decisions}, "decisions")}}
}
