package audit

import (
	"fmt"
	"strconv"
	"strings"
)

type TransferTopicCheck struct {
	ID       string                 `json:"check_id"`
	Topic    string                 `json:"topic"`
	FactID   string                 `json:"transfer_fact_id"`
	Evidence Evidence               `json:"evidence"`
	Witness  TransferCase           `json:"conditional_source_witness"`
	Status   string                 `json:"status"`
	Scope    string                 `json:"scope"`
	Checks   []string               `json:"checks"`
	Proposal *TransferTopicDecision `json:"model_proposal,omitempty"`
}
type TransferTopicDecision struct {
	ID            string         `json:"check_id"`
	Disposition   string         `json:"disposition"`
	Basis         string         `json:"basis"`
	Preconditions string         `json:"preconditions"`
	Suggestion    string         `json:"suggestion"`
	Claim         *TransferClaim `json:"claim,omitempty"`
}

// A source-effect checklist is not a vulnerability label or inferred policy.
// A narrow executable arithmetic model supplies witnesses; uploads never run.
func buildTransferTopicChecks(s Snapshot) []TransferTopicCheck {
	out := []TransferTopicCheck{}
	for _, t := range factsFor(s).Transfers {
		for _, topic := range []string{"same_account_alias", "negative_initial_balance"} {
			r := t.kernel.evaluate(64, "100", "100", "10", true)
			if topic == "negative_initial_balance" {
				r = t.kernel.evaluate(64, "100", "-10", "5", false)
			}
			if !r.Parsed || !r.Allows || r.Wrap || (topic == "same_account_alias" && r.TotalBefore == r.TotalAfter) {
				continue
			}
			out = append(out, TransferTopicCheck{ID: "tt_" + Hash([]byte("transfer-topic/1.0/" + s.Digest + "/" + t.ID + "/" + topic))[:32], Topic: topic, FactID: t.ID, Evidence: t.Evidence, Witness: r, Status: "SOURCE_EFFECT_ONLY", Checks: []string{}, Scope: "Conditional source effect, not a confirmed vulnerability. SDK reads and both writes succeed, stable native-int width; no source execution, chain commit/rollback, policy approval or exhaustive proof. Confirm business requirements before applying advice."})
		}
	}
	return out
}

func verifyTransferTopicClaim(s Snapshot, c TransferTopicCheck, d TransferTopicDecision) bool {
	if d.Claim == nil {
		return false
	}
	v := d.Claim
	var trace *TransferTrace
	for _, t := range factsFor(s).Transfers {
		if t.ID == c.FactID {
			copy := t
			trace = &copy
			break
		}
	}
	if trace == nil || v.FactID != c.FactID || v.Allows == nil || v.Wrap == nil {
		return false
	}
	r := trace.kernel.evaluate(v.Bits, v.From, v.To, v.Amount, v.SameAccount)
	if !r.Parsed || !r.Allows || r.Wrap || !*v.Allows || *v.Wrap || r.FromAfter != v.FromAfter || r.ToAfter != v.ToAfter || r.TotalBefore != v.TotalBefore || r.TotalAfter != v.TotalAfter {
		return false
	}
	switch c.Topic {
	case "same_account_alias":
		return v.Kind == "same_account_effect" && r.SameAccount && r.TotalBefore != r.TotalAfter
	case "negative_initial_balance":
		from, e1 := strconv.ParseInt(v.From, 10, v.Bits)
		to, e2 := strconv.ParseInt(v.To, 10, v.Bits)
		amount, e3 := strconv.ParseInt(v.Amount, 10, v.Bits)
		return v.Kind == "negative_initial_balance_path" && !r.SameAccount && e1 == nil && e2 == nil && e3 == nil && amount >= 0 && (from < 0 || to < 0)
	}
	return false
}

func applyTransferTopicReview(s Snapshot, records []TransferTopicCheck, decisions []TransferTopicDecision) ([]TransferTopicCheck, error) {
	out := append([]TransferTopicCheck{}, records...)
	byID := map[string]TransferTopicDecision{}
	for _, d := range decisions {
		if _, ok := byID[d.ID]; ok {
			return out, fmt.Errorf("TRANSFER_TOPIC_DUPLICATE_ID")
		}
		byID[d.ID] = d
	}
	bad := false
	for i, c := range records {
		d, ok := byID[c.ID]
		if !ok {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "TRANSFER_TOPIC_REVIEW_MISSING")
			bad = true
			continue
		}
		delete(byID, c.ID)
		out[i].Proposal = &d
		valid := d.Disposition == "conditional_effect"
		for _, text := range []string{d.Basis, d.Preconditions, d.Suggestion} {
			if strings.TrimSpace(text) == "" || len(text) > 1800 || len(sdkTextChecks(s, text, sdkReference(s))) > 0 {
				valid = false
			}
			if falseLiteralIntegerSum(text) {
				valid = false
				out[i].Checks = append(out[i].Checks, "TRANSFER_TOPIC_LITERAL_SUM_INCORRECT")
			}
			for _, claim := range []string{"测试均已通过", "已在链上验证", "补丁已验证"} {
				if strings.Contains(text, claim) {
					valid = false
				}
			}
		}
		if !valid || !verifyTransferTopicClaim(s, c, d) {
			out[i].Status = "UNRESOLVED"
			out[i].Checks = append(out[i].Checks, "TRANSFER_TOPIC_CLAIM_OR_REVIEW_UNRESOLVED")
			bad = true
			continue
		}
		out[i].Status = "CONDITIONAL_EFFECT_REVIEW_REQUIRED"
	}
	if bad || len(byID) > 0 {
		return out, fmt.Errorf("TRANSFER_TOPIC_REVIEW_INCOMPLETE_OR_FOREIGN")
	}
	return out, nil
}

const transferTopicReviewContract = ` ADDITIONAL review output field transfer_topic_decisions is REQUIRED when transfer_topic_checks is supplied. Keep normal decisions/business_decisions as before. For EACH check_id return {check_id,disposition:"conditional_effect" or "unresolved",basis,preconditions,suggestion,claim:{fact_id,kind,int_bits,from_balance,to_balance,amount,same_account,source_guards_allow_writes,from_after,to_after,arithmetic_wrap,unique_key_total_before,unique_key_total_after}}. Use claim.fact_id=transfer_fact_id, never the tt_ check ID. Copy the supplied conditional_source_witness VALUES, but omit all_integer_parses_succeed/rejected_by; these are not claim fields. For same_account_alias use kind:"same_account_effect"; explain the FINAL write overwrites the SAME unique key (write_order determines 90 vs 110, not two balances summing to 200). For negative_initial_balance use kind:"negative_initial_balance_path"; explain a NEGATIVE INITIAL balance can reach writes, distinct from a negative amount. A mathematically conserved total does not satisfy a declared nonnegative-initial-balance requirement. These are SOURCE EFFECTS; confirm the business requirement from provided source/policy or leave policy unconfirmed, never declare the contract unsafe/safe just from a probe. Advice must preserve zero rules, key order and SDK errors; for aliasing recommend rejecting equal account keys IF different-account transfer is required; for nonnegative balances check initial values before arithmetic/writes IF required. Output concise Chinese basis/preconditions/suggestion (each about 1-2 sentences), one typed claim per topic; do not duplicate these explanations in the ordinary finding. Correct claims do not prove all prose or an executed repair. `
