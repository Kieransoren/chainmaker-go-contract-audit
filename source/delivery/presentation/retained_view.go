package presentation

import (
	"byns/audit/audit"
	"reflect"
)

// Only an unchanged rule's fixed text may reappear in the reading view after
// a rejected revision. The model's rationale and patch stay in the history.
func retainedSDKRule(c map[string]interface{}) bool {
	o, d, p := object(c["original"]), object(c["draft"]), object(c["model_proposal"])
	id := text(c["candidate_id"])
	if id == "" || id != text(p["candidate_id"]) || text(c["disposition"]) != "unresolved" ||
		text(p["disposition"]) != "revise" || object(p["patch"]) == nil ||
		!recognizedClaimStatus(text(c["claims_status"]), false) || !recognizedClaimStatus(text(c["transfer_claims_status"]), true) {
		return false
	}
	if text(o["category"]) != "CM-G04" || text(o["origin"]) != "RULE" || text(o["evidence_kind"]) != "EXACT" ||
		text(o["reason"]) != audit.UncheckedSDKReason || text(o["suggestion"]) != audit.UncheckedSDKAdvice ||
		text(o["preconditions"]) != audit.UncheckedSDKScope {
		return false
	}
	ev := object(o["evidence"])
	if text(ev["file"]) == "" || text(ev["quote"]) == "" || !reflect.DeepEqual(d["evidence"], ev) ||
		text(o["finding_id"]) == "" || text(d["finding_id"]) != text(o["finding_id"]) || text(d["category"]) != text(o["category"]) {
		return false
	}
	checks := rows(c["checks"])
	if len(checks) == 0 {
		return false
	}
	for _, code := range checks {
		switch text(code) {
		case audit.SDKAdviceArgumentCheck, audit.SDKAdviceReasonCheck:
		default:
			return false
		}
	}
	return true
}

func showRetainedSDKRule(f, original map[string]interface{}) bool {
	return text(f["origin"]) == "RULE" && text(f["category"]) == "CM-G04" && text(f["evidence_kind"]) == "EXACT" &&
		text(f["finding_id"]) == text(original["finding_id"]) && reflect.DeepEqual(f["evidence"], original["evidence"]) &&
		text(f["reason"]) == audit.UncheckedSDKReason && text(f["suggestion"]) == audit.UncheckedSDKAdvice
}
