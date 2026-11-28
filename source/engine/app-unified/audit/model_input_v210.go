package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Validate object keys, never text embedded in complete untrusted source.
// This is a metadata boundary, not a semantic prompt-injection detector.
func validateModelInput210(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	nodes := 0
	if err := walkModelInput210(d, nil, false, 0, &nodes); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
	}
	return nil
}

func privateInputKey210(key string) bool {
	switch strings.ToLower(key) {
	case "expected_categories", "defect_present", "policy_violation", "label_basis", "label_matches_observation", "private_labels", "label_provenance", "ground_truth", "expected_findings":
		return true
	}
	return false
}

func typedPolicy210(raw []byte) bool {
	var policy Policy
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&policy) != nil {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func policySymbolMap210(path []string, typed bool) bool {
	if !typed || len(path) != 2 || path[0] != "business_policy" {
		return false
	}
	switch path[1] {
	case "protected_methods", "numeric_ranges", "caller_requirements", "replay_protection":
		return true
	}
	return false
}

func walkModelInput210(d *json.Decoder, path []string, typed bool, depth int, nodes *int) error {
	*nodes++
	if depth > 64 || *nodes > 16000 {
		return fmt.Errorf("MODEL_INPUT_STRUCTURE_LIMIT")
	}
	tok, err := d.Token()
	if err != nil {
		return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
	}
	delim, container := tok.(json.Delim)
	if !container {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			tok, err = d.Token()
			key, ok := tok.(string)
			if err != nil || !ok {
				return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
			}
			if privateInputKey210(key) && !policySymbolMap210(path, typed) {
				return fmt.Errorf("PRIVATE_LABEL_FIELD_REJECTED")
			}
			if seen[key] {
				return fmt.Errorf("MODEL_INPUT_DUPLICATE_KEY")
			}
			seen[key] = true
			next := append(append([]string(nil), path...), key)
			if len(path) == 0 && key == "business_policy" {
				var raw json.RawMessage
				if d.Decode(&raw) != nil {
					return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
				}
				sub := json.NewDecoder(bytes.NewReader(raw))
				if err = walkModelInput210(sub, next, typedPolicy210(raw), depth+1, nodes); err != nil {
					return err
				}
			} else if err = walkModelInput210(d, next, typed, depth+1, nodes); err != nil {
				return err
			}
		}
		if tok, err = d.Token(); err != nil || tok != json.Delim('}') {
			return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
		}
	case '[':
		// Array traversal must not accidentally acquire an exact policy-map path.
		for d.More() {
			if err = walkModelInput210(d, append(append([]string(nil), path...), "[]"), typed, depth+1, nodes); err != nil {
				return err
			}
		}
		if tok, err = d.Token(); err != nil || tok != json.Delim(']') {
			return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
		}
	default:
		return fmt.Errorf("MODEL_INPUT_STRUCTURE_INVALID")
	}
	return nil
}
