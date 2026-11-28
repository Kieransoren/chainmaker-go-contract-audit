package audit

import (
	"reflect"
	"strings"
)

type reviewSchema map[string]interface{}

func managedReviewResponseFormat() reviewSchema {
	root := reviewJSONSchema(reflect.TypeOf(ReviewOutput{}))
	rows := root["properties"].(reviewSchema)["decisions"].(reviewSchema)
	full := rows["items"].(reviewSchema)
	properties := full["properties"].(reviewSchema)
	plain := make(reviewSchema, len(properties)-1)
	for key, value := range properties {
		if key != "patch" {
			plain[key] = value
		}
	}
	plain["disposition"] = reviewSchema{"type": "string", "enum": []string{"accept", "withdraw", "unresolved"}}
	properties["disposition"] = reviewSchema{"type": "string", "enum": []string{"revise"}}
	required := full["required"].([]string)
	full["required"] = append(append([]string(nil), required...), "patch")
	rows["items"] = reviewSchema{"oneOf": []reviewSchema{
		{"type": "object", "properties": plain, "required": required, "additionalProperties": false},
		full,
	}}
	return reviewSchema{"type": "json_schema", "json_schema": reviewSchema{
		"name":   "chainmaker_candidate_review",
		"strict": true,
		"schema": root,
	}}
}

// Build a closed schema from the review protocol's JSON fields. Adding a field
// to the protocol changes the schema without weakening evidence validation.
func reviewJSONSchema(t reflect.Type) reviewSchema {
	switch t.Kind() {
	case reflect.Ptr:
		return reviewJSONSchema(t.Elem())
	case reflect.String:
		return reviewSchema{"type": "string"}
	case reflect.Bool:
		return reviewSchema{"type": "boolean"}
	case reflect.Int, reflect.Int64:
		return reviewSchema{"type": "integer"}
	case reflect.Slice:
		return reviewSchema{"type": "array", "items": reviewJSONSchema(t.Elem())}
	case reflect.Struct:
		properties := make(reviewSchema, t.NumField())
		required := make([]string, 0, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if field.PkgPath != "" {
				continue
			}
			name, option, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			properties[name] = reviewJSONSchema(field.Type)
			if option != "omitempty" {
				required = append(required, name)
			}
		}
		out := reviewSchema{"type": "object", "properties": properties, "additionalProperties": false}
		if len(required) > 0 {
			out["required"] = required
		}
		return out
	default:
		panic("unsupported review schema field type: " + t.String())
	}
}
