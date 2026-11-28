package audit

import (
	"bytes"
	"encoding/json"
	"sort"
)

const sourceEvidenceProtocol242 = ` SOURCE EVIDENCE REFERENCES: in source fact and repair planning packets, {"evidence_ref242":"ID"} is exactly the full Evidence object in top-level source_repair_evidence_pool242. Resolve it before reading evidence. This is lossless encoding of duplicate evidence only; original source files, numeric facts and model fields remain present and untrusted data. `

type RepairEvidenceCompaction242 struct {
	BeforeMessageBytes int               `json:"before_message_bytes"`
	AfterMessageBytes  int               `json:"after_message_bytes"`
	References         int               `json:"references"`
	PoolEntries        int               `json:"pool_entries"`
	PlanSHA            map[string]string `json:"original_plan_canonical_sha256"`
	ExpandedSHA        map[string]string `json:"expanded_plan_canonical_sha256"`
}

func repairEvidence242(s Snapshot, m map[string]interface{}, minBytes int) (string, bool) {
	if len(m) != 6 {
		return "", false
	}
	for _, key := range []string{"file", "start_byte", "end_byte", "start_line", "end_line", "quote"} {
		if _, ok := m[key]; !ok {
			return "", false
		}
	}
	raw, e := json.Marshal(m)
	if e != nil || len(raw) < minBytes {
		return "", false
	}
	var evidence Evidence
	if json.Unmarshal(raw, &evidence) != nil || ValidateEvidence(s, evidence) != nil {
		return "", false
	}
	return "se_" + Hash(raw)[:32], true
}
func walkRepairEvidence242(s Snapshot, v interface{}, minBytes int, visit func(string, map[string]interface{})) {
	switch n := v.(type) {
	case map[string]interface{}:
		if key, ok := repairEvidence242(s, n, minBytes); ok {
			visit(key, n)
			return
		}
		keys := []string{}
		for key := range n {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			walkRepairEvidence242(s, n[key], minBytes, visit)
		}
	case []interface{}:
		for _, x := range n {
			walkRepairEvidence242(s, x, minBytes, visit)
		}
	}
}
func rewriteRepairEvidence242(s Snapshot, v interface{}, minBytes int, pool map[string]interface{}, count *int) interface{} {
	switch n := v.(type) {
	case map[string]interface{}:
		if key, ok := repairEvidence242(s, n, minBytes); ok {
			if _, exists := pool[key]; exists {
				*count++
				return map[string]interface{}{"evidence_ref242": key}
			}
		}
		out := map[string]interface{}{}
		for key, value := range n {
			out[key] = rewriteRepairEvidence242(s, value, minBytes, pool, count)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, value := range n {
			out[i] = rewriteRepairEvidence242(s, value, minBytes, pool, count)
		}
		return out
	}
	return v
}
func expandRepairEvidence242(v interface{}, pool map[string]interface{}) (interface{}, bool) {
	switch n := v.(type) {
	case map[string]interface{}:
		if id, ok := n["evidence_ref242"].(string); ok {
			if len(n) != 1 {
				return nil, false
			}
			value, exists := pool[id]
			return value, exists
		}
		out := map[string]interface{}{}
		for key, value := range n {
			expanded, ok := expandRepairEvidence242(value, pool)
			if !ok {
				return nil, false
			}
			out[key] = expanded
		}
		return out, true
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, value := range n {
			expanded, ok := expandRepairEvidence242(value, pool)
			if !ok {
				return nil, false
			}
			out[i] = expanded
		}
		return out, true
	}
	return v, true
}

// A request-local encoding view only. Full typed FieldPlans and validation state
// remain untouched. json.Number preserves signed64 boundary literals exactly.
func compactRepairEvidence242(s Snapshot, data map[string]interface{}) *RepairEvidenceCompaction242 {
	return compactRepairEvidenceAtSize(s, data, 256)
}

func compactRepairEvidenceAtSize(s Snapshot, data map[string]interface{}, minBytes int) *RepairEvidenceCompaction242 {
	return compactModelEvidence(s, data, minBytes, false)
}

func compactModelEvidence(s Snapshot, data map[string]interface{}, minBytes int, discovery bool) *RepairEvidenceCompaction242 {
	if !s.sourceRepairs242 {
		return nil
	}
	if _, exists := data["source_repair_evidence_pool242"]; exists {
		return nil
	}
	items, ok := data["candidates"].([]map[string]interface{})
	if !ok && !discovery {
		// Business field repairs have a typed source-bound plan and no
		// candidate list. Preserve that shape when pooling their evidence.
		if plan, exists := data["business_field_repair_plan229"].(*BusinessFieldRepairPlan229); !exists || plan == nil || plan.SourceDigest != s.Digest {
			return nil
		}
	}
	plans := map[int]interface{}{}
	counts := map[string]int{}
	values := map[string]interface{}{}
	for i, item := range items {
		plan, exists := item["repair_field_plan"]
		if !exists {
			continue
		}
		raw, e := json.Marshal(plan)
		if e != nil {
			return nil
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value interface{}
		if decoder.Decode(&value) != nil {
			return nil
		}
		plans[i] = value
		walkRepairEvidence242(s, value, minBytes, func(id string, e map[string]interface{}) { counts[id]++; values[id] = e })
	}
	top := map[string]interface{}{}
	for key, value := range data {
		if discovery && key != "business_checks" {
			continue
		}
		if key == "candidates" || key == "files" || key == "source_lines" || key == "sdk_reference" || key == "business_policy" {
			continue
		}
		raw, e := json.Marshal(value)
		if e != nil {
			return nil
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var generic interface{}
		if decoder.Decode(&generic) != nil {
			return nil
		}
		top[key] = generic
		walkRepairEvidence242(s, generic, minBytes, func(id string, e map[string]interface{}) { counts[id]++; values[id] = e })
	}
	pool := map[string]interface{}{}
	for id, n := range counts {
		if n < 2 {
			continue
		}
		if minBytes < 256 {
			// The short-span pass includes an entry only if storing it once
			// plus its references costs less than repeating the original.
			object, _ := json.Marshal(values[id])
			ref, _ := json.Marshal(map[string]string{"evidence_ref242": id})
			if n*len(object) <= len(object)+len(id)+4+n*len(ref) {
				continue
			}
		}
		pool[id] = values[id]
	}
	if len(pool) == 0 {
		return nil
	}
	stats := &RepairEvidenceCompaction242{PoolEntries: len(pool), PlanSHA: map[string]string{}, ExpandedSHA: map[string]string{}}
	next := make([]map[string]interface{}, len(items))
	for i, item := range items {
		copy := map[string]interface{}{}
		for key, value := range item {
			copy[key] = value
		}
		next[i] = copy
		plan, exists := plans[i]
		if !exists {
			continue
		}
		rewritten := rewriteRepairEvidence242(s, plan, minBytes, pool, &stats.References)
		expanded, ok := expandRepairEvidence242(rewritten, pool)
		if !ok {
			return nil
		}
		original, _ := json.Marshal(plan)
		restored, _ := json.Marshal(expanded)
		if !bytes.Equal(original, restored) {
			return nil
		}
		id, _ := item["candidate_id"].(string)
		stats.PlanSHA[id] = Hash(original)
		stats.ExpandedSHA[id] = Hash(restored)
		wire, e := json.Marshal(rewritten)
		if e != nil {
			return nil
		}
		copy["repair_field_plan"] = json.RawMessage(wire)
	}
	updates := map[string]interface{}{}
	for key, value := range top {
		count := 0
		rewritten := rewriteRepairEvidence242(s, value, minBytes, pool, &count)
		if count == 0 {
			continue
		}
		expanded, ok := expandRepairEvidence242(rewritten, pool)
		if !ok {
			return nil
		}
		original, _ := json.Marshal(value)
		restored, _ := json.Marshal(expanded)
		if !bytes.Equal(original, restored) {
			return nil
		}
		stats.PlanSHA["top:"+key] = Hash(original)
		stats.ExpandedSHA["top:"+key] = Hash(restored)
		wire, e := json.Marshal(rewritten)
		if e != nil {
			return nil
		}
		updates[key] = json.RawMessage(wire)
		stats.References += count
	}
	for key, value := range updates {
		data[key] = value
	}
	if !discovery && ok {
		data["candidates"] = next
	}
	data["source_repair_evidence_pool242"] = pool
	return stats
}
