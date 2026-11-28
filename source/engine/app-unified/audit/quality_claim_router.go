package audit

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
)

type ClaimRoutingWitness struct {
	Actor         string   `json:"actor"`
	Policy        string   `json:"policy"`
	OriginalError string   `json:"original_error"`
	OriginalSHA   string   `json:"original_sha256"`
	CanonicalSHA  string   `json:"canonical_sha256"`
	Candidates    []string `json:"routed_candidate_ids"`
	DurationUS    int64    `json:"host_duration_us"`
}

func strictClaimDecode(raw []byte, out interface{}) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return false
	}
	var extra interface{}
	return d.Decode(&extra) == io.EOF
}

// Route only an entire, exclusively typed transfer array accidentally placed in
// `claims`. No values, text, IDs or decisions are repaired. The canonical output
// still passes the normal strict schema, source binding and arithmetic checks.
func routeMisfiledTransferClaims(raw string) (ReviewOutput, *ClaimRoutingWitness, bool) {
	start := time.Now()
	var empty ReviewOutput
	if len(raw) > 128*1024 || rejectDuplicateKeys([]byte(raw)) != nil {
		return empty, nil, false
	}
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &root) != nil || root == nil {
		return empty, nil, false
	}
	var decisions []map[string]json.RawMessage
	if json.Unmarshal(root["decisions"], &decisions) != nil || len(decisions) == 0 || len(decisions) > 40 {
		return empty, nil, false
	}
	routed := []string{}
	for _, d := range decisions {
		v, has := d["claims"]
		if !has {
			continue
		}
		var claims []json.RawMessage
		if json.Unmarshal(v, &claims) != nil || len(claims) == 0 {
			continue
		}
		if _, exists := d["transfer_claims"]; exists {
			return empty, nil, false
		}
		if len(claims) > 8 {
			return empty, nil, false
		}
		for _, value := range claims {
			var c TransferClaim
			if !strictClaimDecode(value, &c) || !regexp.MustCompile(`^tf_[a-f0-9]{32}$`).MatchString(c.FactID) {
				return empty, nil, false
			}
			switch c.Kind {
			case "negative_amount_path", "overflow_path", "same_account_effect", "fully_guarded_arithmetic":
			default:
				return empty, nil, false
			}
		}
		var id string
		if json.Unmarshal(d["candidate_id"], &id) != nil || !regexp.MustCompile(`^candidate-[0-9]{4}$`).MatchString(id) {
			return empty, nil, false
		}
		d["transfer_claims"] = v
		delete(d, "claims")
		routed = append(routed, id)
	}
	if len(routed) == 0 {
		return empty, nil, false
	}
	canonicalDecisions, err := json.Marshal(decisions)
	if err != nil {
		return empty, nil, false
	}
	root["decisions"] = canonicalDecisions
	canonical, err := json.Marshal(root)
	if err != nil {
		return empty, nil, false
	}
	var out ReviewOutput
	if !strictClaimDecode(canonical, &out) {
		return empty, nil, false
	}
	w := &ClaimRoutingWitness{Actor: "HOST_TYPED_CLAIM_FIELD_ROUTER", Policy: "typed-transfer-router/1.0", OriginalError: "MODEL_SCHEMA_INVALID", OriginalSHA: Hash([]byte(raw)), CanonicalSHA: Hash(canonical), Candidates: routed, DurationUS: time.Since(start).Microseconds()}
	return out, w, true
}
