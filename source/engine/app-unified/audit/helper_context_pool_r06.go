package audit

import (
	"bytes"
	"encoding/json"
)

const helperContextPoolProtocolR06 = ` HELPER CONTEXT REFERENCES: {"helper_context_ref_r06":"ID"} means exactly the full HOST helper context in top-level source_helper_context_pool_r06. Resolve it before interpreting signatures, source spans, finite cases or obligations. This is lossless deduplication of identical source-bound HOST context objects only; source files, proposed model fields, failed fields and every other input remain present. Never emit these input-only references as model decision fields. `

type HelperContextCompactionR06 struct {
	Policy             string `json:"policy"`
	SourceDigest       string `json:"source_digest"`
	References         int    `json:"references"`
	PoolEntries        int    `json:"pool_entries"`
	OriginalSHA        string `json:"original_input_canonical_sha256"`
	ExpandedSHA        string `json:"expanded_input_canonical_sha256"`
	BeforeMessageBytes int    `json:"before_message_bytes"`
	AfterMessageBytes  int    `json:"after_message_bytes"`
	Scope              string `json:"scope"`
}

func genericHelperInputR06(value interface{}) (interface{}, []byte, bool) {
	raw, e := json.Marshal(value)
	if e != nil {
		return nil, nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var generic interface{}
	if decoder.Decode(&generic) != nil {
		return nil, nil, false
	}
	canonical, e := json.Marshal(generic)
	return generic, canonical, e == nil
}
func rewriteHelperContextsR06(v interface{}, trusted map[string][]byte, count *int) interface{} {
	switch n := v.(type) {
	case map[string]interface{}:
		if id, ok := n["binding_id"].(string); ok {
			if expected, exists := trusted[id]; exists {
				actual, e := json.Marshal(n)
				if e == nil && bytes.Equal(actual, expected) {
					*count++
					return map[string]interface{}{"helper_context_ref_r06": id}
				}
			}
		}
		out := map[string]interface{}{}
		for k, v := range n {
			out[k] = rewriteHelperContextsR06(v, trusted, count)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, v := range n {
			out[i] = rewriteHelperContextsR06(v, trusted, count)
		}
		return out
	}
	return v
}
func expandHelperContextsR06(v interface{}, pool map[string]interface{}) (interface{}, bool) {
	switch n := v.(type) {
	case map[string]interface{}:
		if id, exists := n["helper_context_ref_r06"]; exists {
			key, ok := id.(string)
			if !ok || len(n) != 1 {
				return nil, false
			}
			value, ok := pool[key]
			return value, ok
		}
		out := map[string]interface{}{}
		for k, v := range n {
			expanded, ok := expandHelperContextsR06(v, pool)
			if !ok {
				return nil, false
			}
			out[k] = expanded
		}
		return out, true
	case []interface{}:
		out := make([]interface{}, len(n))
		for i, v := range n {
			expanded, ok := expandHelperContextsR06(v, pool)
			if !ok {
				return nil, false
			}
			out[i] = expanded
		}
		return out, true
	}
	return v, true
}

// A wire view only. Full typed reports and FieldPlans stay untouched. Only
// byte-identical contexts recomputed from this snapshot can enter the pool.
func compactHelperContextsR06(s Snapshot, data map[string]interface{}) *HelperContextCompactionR06 {
	if !s.helperContextsR06 {
		return nil
	}
	if _, exists := data["source_helper_context_pool_r06"]; exists {
		return nil
	}
	contexts := helperContextInputsR06(s)
	if len(contexts) == 0 {
		return nil
	}
	trusted := map[string][]byte{}
	pool := map[string]interface{}{}
	for _, ctx := range contexts {
		generic, raw, ok := genericHelperInputR06(ctx)
		if !ok {
			return nil
		}
		if previous, exists := trusted[ctx.ID]; exists && !bytes.Equal(previous, raw) {
			return nil
		}
		trusted[ctx.ID] = raw
		pool[ctx.ID] = generic
	}
	generic, original, ok := genericHelperInputR06(data)
	if !ok {
		return nil
	}
	root, ok := generic.(map[string]interface{})
	if !ok {
		return nil
	}
	next := map[string]interface{}{}
	references := 0
	for key, value := range root {
		if key == "files" || key == "source_lines" || key == "business_policy" || key == "sdk_reference" {
			next[key] = value
			continue
		}
		next[key] = rewriteHelperContextsR06(value, trusted, &references)
	}
	if references < 2 {
		return nil
	}
	expanded, ok := expandHelperContextsR06(next, pool)
	if !ok {
		return nil
	}
	restored, e := json.Marshal(expanded)
	if e != nil || !bytes.Equal(original, restored) {
		return nil
	}
	updates := map[string]interface{}{}
	for key, value := range next {
		before, _ := json.Marshal(root[key])
		after, e := json.Marshal(value)
		if e != nil {
			return nil
		}
		if bytes.Equal(before, after) {
			continue
		}
		if key == "candidates" {
			items, ok := value.([]interface{})
			if !ok {
				return nil
			}
			typed := make([]map[string]interface{}, len(items))
			for i, v := range items {
				m, ok := v.(map[string]interface{})
				if !ok {
					return nil
				}
				typed[i] = m
			}
			updates[key] = typed
		} else {
			updates[key] = json.RawMessage(after)
		}
	}
	for key, value := range updates {
		data[key] = value
	}
	data["source_helper_context_pool_r06"] = pool
	return &HelperContextCompactionR06{Policy: "lossless-source-helper-context-pool/1.0", SourceDigest: s.Digest, References: references, PoolEntries: len(pool), OriginalSHA: Hash(original), ExpandedSHA: Hash(restored), Scope: "Request-local wire encoding only. Every pooled object exactly matches a current source/policy/SDK-bound HOST context; expanding all references reproduces the entire original canonical input byte-for-byte with json.Number. Source files and model text are retained. No semantic, execution, cost or patch approval."}
}
