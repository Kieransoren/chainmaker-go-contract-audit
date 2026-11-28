package audit

import (
	"bytes"
	"encoding/json"
)

type ReviewMetadataWitness struct {
	Actor         string `json:"actor"`
	Policy        string `json:"policy"`
	OriginalError string `json:"original_error"`
	OriginalSHA   string `json:"original_sha256"`
	CanonicalSHA  string `json:"canonical_sha256"`
	Field         string `json:"field"`
	Value         string `json:"value"`
}

// Normalize a single known response-format marker for business-only reviews.
// The canonical response is still subject to the usual schema and evidence checks.
func normalizeBusinessReviewFormatMarker(raw string) (ReviewOutput, *ReviewMetadataWitness) {
	var empty ReviewOutput
	if len(raw) > 128*1024 || rejectDuplicateKeys([]byte(raw)) != nil {
		return empty, nil
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &object) != nil ||
		!bytes.Equal(bytes.TrimSpace(object["type"]), []byte(`"json_object"`)) {
		return empty, nil
	}
	for field := range object {
		switch field {
		case "type", "decisions", "business_decisions", "return_contract_decisions", "transfer_topic_decisions":
		default:
			return empty, nil
		}
	}
	var decisions []json.RawMessage
	if json.Unmarshal(object["decisions"], &decisions) != nil || decisions == nil || len(decisions) != 0 {
		return empty, nil
	}
	delete(object, "type")
	canonical, err := json.Marshal(object)
	var out ReviewOutput
	if err != nil || !strictClaimDecode(canonical, &out) || len(out.BusinessDecisions) == 0 ||
		len(out.SourceReturnDecisions) != 0 || len(out.TransferTopicDecisions) != 0 {
		return empty, nil
	}
	return out, &ReviewMetadataWitness{
		Actor: "HOST_REVIEW_METADATA_NORMALIZER", Policy: "business-review-format-marker/1.0",
		OriginalError: "MODEL_SCHEMA_INVALID", OriginalSHA: Hash([]byte(raw)), CanonicalSHA: Hash(canonical),
		Field: "type", Value: "json_object",
	}
}
