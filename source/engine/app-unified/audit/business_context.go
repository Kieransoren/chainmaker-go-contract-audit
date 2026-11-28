package audit

import (
	"encoding/json"
	"fmt"
)

// The repair plan already carries complete typed success paths. Replace only
// byte-identical projections with references into that same request. Full source,
// policy, SDK reference, unmatched paths and unsupported-flow records stay intact.
// Never deduplicate using a path ID alone: IDs do not prove equal evidence.
func deduplicateBusinessSuccessPaths(plan *BusinessFieldRepairPlan229, data map[string]interface{}) map[string]interface{} {
	if plan == nil {
		return data
	}
	analysis, ok := data["sdk_success_paths"].(map[string]interface{})
	if !ok || analysis["source_digest"] != plan.SourceDigest {
		return data
	}
	paths, ok := analysis["paths"].([]map[string]interface{})
	if !ok {
		return data
	}
	refs := map[string]map[string]interface{}{}
	for i, item := range plan.Items {
		for j, path := range item.SuccessPaths {
			if path.SourceDigest != plan.SourceDigest {
				continue
			}
			projection := sdkSuccessPathInput194(SDKSuccessPathAnalysis194{Paths: []SDKSuccessPath194{path}})["paths"].([]map[string]interface{})[0]
			key := string(JSON(projection))
			if _, exists := refs[key]; !exists {
				refs[key] = map[string]interface{}{"path_id": path.ID, "source_fact_json_pointer": fmt.Sprintf("/business_field_repair_plan229/items/%d/conditional_source_success_paths/%d", i, j), "source_fact_sha256": Hash(JSON(path))}
			}
		}
	}
	changed := false
	projected := make([]map[string]interface{}, len(paths))
	for i, path := range paths {
		projected[i] = path
		if ref, exists := refs[string(JSON(path))]; exists {
			projected[i], changed = ref, true
		}
	}
	if !changed {
		return data
	}
	copyAnalysis := map[string]interface{}{}
	for k, v := range analysis {
		copyAnalysis[k] = v
	}
	copyAnalysis["paths"] = projected
	result := map[string]interface{}{}
	for k, v := range data {
		result[k] = v
	}
	result["sdk_success_paths"] = copyAnalysis
	result["source_fact_reference_contract"] = "source_fact_json_pointer resolves within this same JSON request to the complete typed path in business_field_repair_plan229. Read that full path; it replaces an identical duplicate projection, not missing source. The SHA256 binds the host's indented JSON serialization of that typed path. Unsupported and unmatched paths remain inline. No execution, ledger commit or semantic approval is implied."
	before, beforeErr := json.Marshal(data)
	after, afterErr := json.Marshal(result)
	if beforeErr != nil || afterErr != nil || len(after) >= len(before) {
		return data
	}
	return result
}
