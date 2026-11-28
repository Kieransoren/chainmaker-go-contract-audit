package audit

import "strings"

type objectDiscoveryFormatKey struct{}

const objectRoleDiscoveryInstructions = " Check the authorization policy only at its declared entry and scoped write. A required Origin call and a Sender call have distinct meaning. Trace the request argument and local helper before claiming the protected write is reachable. For other categories, review the next branch: a checked error or SafeAdd with failure handling does not establish a finding, and a local StoreMap handle is not package state. Avoid repeating an already supplied rule candidate. Copy the full physical source line including leading tabs and spaces, without the line ending. Return an empty findings array whenever the source yields no additional verified candidate."

func hasObjectRolePolicy(policy Policy) bool {
	for _, role := range storeMapRoles(policy) {
		if strings.HasPrefix(role.ProtectedKey, "$") {
			return true
		}
	}
	return false
}

func localPathReviewIDs(input map[string]interface{}) ([]string, bool) {
	_, hasRoles := input["storemap_role_policies"]
	_, hasScope := input["storemap_role_scope"]
	if !hasRoles && !hasScope {
		return plainPathReviewIDs(input)
	}
	policies, ok := input["storemap_role_policies"].(map[string]StoreMapRolePolicy)
	scope, _ := input["storemap_role_scope"].(string)
	rows, rowsOK := input["candidates"].([]map[string]interface{})
	if !ok || !rowsOK || len(rows) == 0 || scope != storeRoleScope {
		return nil, false
	}
	hasObject := false
	for _, row := range rows {
		paths, _ := row["host_security_paths"].([]SecurityPath)
		for _, path := range paths {
			role := path.StoreRole
			if role == nil {
				continue
			}
			policy, declared := policies[path.Entry]
			if !declared || role.Policy != policy || role.Scope != scope {
				return nil, false
			}
			if strings.HasPrefix(policy.ProtectedKey, "$") {
				if role.ObjectInput == nil || role.ObjectInput.Quote == "" || path.Status != storeRolePathMissing {
					return nil, false
				}
				hasObject = true
			}
		}
	}
	if !hasObject {
		return nil, false
	}
	plain := make(map[string]interface{}, len(input)-2)
	for key, value := range input {
		if key != "storemap_role_policies" && key != "storemap_role_scope" {
			plain[key] = value
		}
	}
	return plainPathReviewIDs(plain)
}

func objectDiscoveryFormat(categories []string, ruleIDs ...string) interface{} {
    return objectDiscoverySchema(categories, nil, 0, ruleIDs...)
}

func objectDiscoverySchema(categories, paths []string, maxLine int, ruleIDs ...string) interface{} {
	type schema = map[string]interface{}
	text := schema{"type": "string", "minLength": 1}
	object := func(fields schema, required ...string) schema {
		return schema{"type": "object", "properties": fields, "required": required, "additionalProperties": false}
	}
	evidence := object(schema{"file": text, "quote": text}, "file", "quote")
    if len(paths) != 0 {
		line := schema{"type":"integer","minimum":1}
		if maxLine > 0 { line["maximum"] = maxLine }
		evidence = object(schema{"file":schema{"type":"string","enum":paths},"start_line":line},"file","start_line")
    }
	finding := object(schema{"category": schema{"type": "string", "enum": categories},
		"evidence": evidence, "reason": text, "preconditions": text, "suggestion": text},
		"category", "evidence", "reason", "preconditions", "suggestion")
	items := schema{"type": "array", "maxItems": 20, "items": finding}
	fields := schema{"findings": items}
    name := "chainmaker_object_discovery"
    if len(ruleIDs) > 0 {
        name = "chainmaker_object_discovery_with_rule_refs"
        fields["existing_rule_ids"] = schema{"type":"array", "maxItems":len(ruleIDs),
            "items":schema{"type":"string", "enum":ruleIDs}}
    }
    return schema{"type":"json_schema", "json_schema":schema{"name":name, "strict":true, "schema":object(fields, "findings")}}
}
