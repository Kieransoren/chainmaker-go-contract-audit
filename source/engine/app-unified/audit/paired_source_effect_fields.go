package audit

func pairedEffectFieldKind(kind string) bool {
	return kind == "environment_sdk_payload_path" || kind == "logged_sdk_error_response"
}

func sameEffectFieldProof(a, b SourceFieldTemplate242) bool {
	return a.Kind == b.Kind && a.ProofSHA != "" && a.ProofSHA == b.ProofSHA &&
		a.SourceDigest != "" && a.SourceDigest == b.SourceDigest && a.PolicyDigest == b.PolicyDigest && a.Evidence == b.Evidence
}

// Select the two operative statements together. A local effect proof serves
// both fields or neither; it cannot absorb fields proved by other templates.
func addPairedEffectFields(catalog []SourceFieldTemplate242, chosen map[string]SourceFieldTemplate242) {
	var reason, preconditions SourceFieldTemplate242
	for _, field := range catalog {
		if !pairedEffectFieldKind(field.Kind) {
			continue
		}
		switch field.Field {
		case "reason":
			if reason.ID != "" {
				return
			}
			reason = field
		case "preconditions":
			if preconditions.ID != "" {
				return
			}
			preconditions = field
		}
	}
	if reason.ID == "" || preconditions.ID == "" || !sameEffectFieldProof(reason, preconditions) {
		return
	}
	for _, field := range chosen {
		if !sameEffectFieldProof(reason, field) {
			return
		}
	}
	chosen["reason"], chosen["preconditions"] = reason, preconditions
}
