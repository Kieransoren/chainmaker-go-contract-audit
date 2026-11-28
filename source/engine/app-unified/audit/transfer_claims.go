package audit

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type TransferClaim struct {
	FactID      string `json:"fact_id"`
	Kind        string `json:"kind"`
	Bits        int    `json:"int_bits,omitempty"`
	From        string `json:"from_balance,omitempty"`
	To          string `json:"to_balance,omitempty"`
	Amount      string `json:"amount,omitempty"`
	SameAccount bool   `json:"same_account,omitempty"`
	Allows      *bool  `json:"source_guards_allow_writes,omitempty"`
	FromAfter   string `json:"from_after,omitempty"`
	ToAfter     string `json:"to_after,omitempty"`
	Wrap        *bool  `json:"arithmetic_wrap,omitempty"`
	TotalBefore string `json:"unique_key_total_before,omitempty"`
	TotalAfter  string `json:"unique_key_total_after,omitempty"`
}

func transfersForFinding(s Snapshot, f Finding) []TransferTrace {
	out := []TransferTrace{}
	if f.Category != "CM-G05" {
		return out
	}
	for _, t := range factsFor(s).Transfers {
		if factOverlaps(t.Evidence, f.Evidence) {
			out = append(out, t)
		}
	}
	return out
}

func requiredTransferFacts(s Snapshot, f Finding) []map[string]string {
	out := []map[string]string{}
	for _, t := range transfersForFinding(s, f) {
		out = append(out, map[string]string{"fact_id": t.ID, "source_kind": "native_transfer", "on_accept_or_revise": "Supply transfer_claims with a negative_amount_path, overflow_path, or same_account_effect counterexample recomputed from source. State width, inputs, guard result, wrapped balances and unique-key totals explicitly.", "on_withdraw": "fully_guarded_arithmetic only when closed_arithmetic_guards_complete=true, otherwise unresolved; no whole-business safety proof"})
	}
	return out
}

func verifyTransferClaims(s Snapshot, f Finding, d ReviewDecision) ([]string, string) {
	if d.Disposition == "unresolved" {
		return nil, "UNRESOLVED"
	}
	required := map[string]TransferTrace{}
	for _, t := range transfersForFinding(s, f) {
		required[t.ID] = t
	}
	if len(d.TransferClaims) > 8 {
		return []string{"TRANSFER_CLAIM_LIMIT"}, "UNRESOLVED"
	}
	checks := []string{}
	fulfilled := map[string]bool{}
	seen := map[string]bool{}
	for _, c := range d.TransferClaims {
		t, ok := required[c.FactID]
		if !ok {
			checks = append(checks, "TRANSFER_FACT_NOT_BOUND_TO_CANDIDATE")
			continue
		}
		key := string(JSON(c))
		if seen[key] {
			checks = append(checks, "DUPLICATE_TRANSFER_CLAIM")
			continue
		}
		seen[key] = true
		if c.Kind == "fully_guarded_arithmetic" {
			if d.Disposition != "withdraw" || !t.FullyGuarded || c.Bits != 0 || c.From != "" || c.To != "" || c.Amount != "" || c.SameAccount || c.Allows != nil || c.Wrap != nil || c.FromAfter != "" || c.ToAfter != "" || c.TotalBefore != "" || c.TotalAfter != "" {
				checks = append(checks, "TRANSFER_CLOSED_GUARDS_NOT_PROVED")
				continue
			}
			fulfilled[c.FactID] = true
			continue
		}
		if d.Disposition == "withdraw" || c.Allows == nil || c.Wrap == nil {
			checks = append(checks, "TRANSFER_CLAIM_SCHEMA_INVALID")
			continue
		}
		r := t.kernel.evaluate(c.Bits, c.From, c.To, c.Amount, c.SameAccount)
		if !r.Parsed || !r.Allows || *c.Allows != r.Allows || *c.Wrap != r.Wrap || c.FromAfter != r.FromAfter || c.ToAfter != r.ToAfter || c.TotalBefore != r.TotalBefore || c.TotalAfter != r.TotalAfter {
			checks = append(checks, "TRANSFER_CLAIM_VALUE_MISMATCH")
			continue
		}
		a, err := strconv.ParseInt(c.Amount, 10, c.Bits)
		valid := err == nil
		switch c.Kind {
		case "negative_amount_path":
			valid = valid && a < 0 && !r.SameAccount && !r.Wrap
		case "overflow_path":
			valid = valid && r.Wrap
		case "same_account_effect":
			valid = valid && r.SameAccount && r.TotalBefore != r.TotalAfter
		default:
			valid = false
		}
		if !valid {
			checks = append(checks, "TRANSFER_CLAIM_KIND_NOT_ESTABLISHED")
			continue
		}
		fulfilled[c.FactID] = true
	}
	for id := range required {
		if !fulfilled[id] {
			checks = append(checks, "REQUIRED_TRANSFER_CLAIM_MISSING:"+id)
		}
	}
	sort.Strings(checks)
	if len(checks) > 0 {
		return checks, "UNRESOLVED"
	}
	if len(required) == 0 {
		return nil, "NOT_APPLICABLE"
	}
	return nil, "VERIFIED_CONDITIONAL_SOURCE_TRANSITION"
}

// Conservative explicit-precondition obligations; not general prose semantics.
func transferPostTextChecks(s Snapshot, f Finding) []string {
	out := []string{}
	out = append(out, transferUniversalGuardChecks(s, f)...)
	out = append(out, transferScopedTextChecks(s, f)...)
	if len(transfersForFinding(s, f)) > 0 && falseLiteralIntegerSum(f.Reason+"；"+f.Preconditions+"；"+f.Suggestion) {
		out = append(out, "TRANSFER_LITERAL_SUM_INCORRECT")
	}
	for _, t := range transfersForFinding(s, f) {
		// MaxInt - a receiver balance can itself wrap when that balance is
		// negative. A verified example does not certify the suggested guard.
		to := regexp.QuoteMeta(t.Symbols["receiver_balance"])
		unsafeBound := proposedUnsafeTransferBound(f.Suggestion, to)
		if s.legacyAdviceNegation {
			unsafeBound = proposedUnsafeTransferBoundLegacy(f.Suggestion, to)
		}
		nonnegativeReceiver := regexp.MustCompile(to+`\s*(?:>=|≥)\s*0`).MatchString(f.Preconditions+" "+f.Suggestion) || regexp.MustCompile(`(?:接收|收款).{0,6}余额.{0,8}(?:非负|大于等于零)`).MatchString(f.Preconditions+" "+f.Suggestion)
		if unsafeBound && !nonnegativeReceiver {
			out = append(out, "TRANSFER_ADVICE_BOUND_SUBTRACTION_MAY_WRAP")
		}
		// Under a real funds guard and an explicitly nonnegative amount,
		// subtraction cannot underflow. Keep an impossible alternative visible.
		from, amount := regexp.QuoteMeta(t.Symbols["sender_balance"]), regexp.QuoteMeta(t.Symbols["amount"])
		nonnegativeAmount := regexp.MustCompile(amount+`\s*(?:>=|≥)\s*0`).MatchString(f.Preconditions) || regexp.MustCompile(amount+`.{0,12}非负`).MatchString(f.Preconditions)
		underflow := regexp.MustCompile(from + `\s*-\s*` + amount + `\s*(?:下溢|(?:发生|出现).{0,3}下溢)`).MatchString(f.Reason + " " + f.Preconditions)
		for _, guard := range t.kernel.guards {
			if guard.kind == "insufficient_balance" && nonnegativeAmount && underflow {
				out = append(out, "TRANSFER_SENDER_UNDERFLOW_CONTRADICTS_GUARDS")
				break
			}
		}
		reason := transferRiskNarrative(t, f.Reason)
		if !hasNegativeTransferNarrative(reason) {
			continue
		}
		funds := regexp.MustCompile(from+`\s*(?:>=|≥)\s*`+amount).MatchString(f.Preconditions) || regexp.MustCompile(`(?:转出|付款|发送).{0,8}余额.{0,8}(?:大于等于|不少于|不低于|>=|≥).{0,8}(?:金额|额度)`).MatchString(f.Preconditions)
		if !funds {
			out = append(out, "TRANSFER_BALANCE_PRECONDITION_UNSPECIFIED:"+t.Symbols["sender_balance"]+">="+t.Symbols["amount"])
		}
		if strings.Contains(reason, "总量守恒") || strings.Contains(reason, "总额不变") {
			keys := regexp.MustCompile(regexp.QuoteMeta(t.Symbols["sender_key"])+`\s*!=\s*`+regexp.QuoteMeta(t.Symbols["receiver_key"])).MatchString(f.Preconditions) || strings.Contains(f.Preconditions, "不同账户") || strings.Contains(f.Preconditions, "账户不同")
			nowrap := explicitTransferNoWrap(f.Preconditions)
			if !keys || !nowrap {
				out = append(out, "TRANSFER_CONSERVATION_PRECONDITIONS_UNSPECIFIED")
			}
		}
		// A negative input alone does not establish reverse movement: aliasing
		// and native integer wrap can invalidate that prose while one example
		// remains correct. This is an explicit obligation, not an NLP proof.
		direction := strings.Contains(reason, "反向") || strings.Contains(reason, "反转") || regexp.MustCompile(`(?:余额|Balance).{0,12}增加`).MatchString(reason)
		if direction {
			keys := regexp.MustCompile(regexp.QuoteMeta(t.Symbols["sender_key"])+`\s*!=\s*`+regexp.QuoteMeta(t.Symbols["receiver_key"])).MatchString(f.Preconditions) || strings.Contains(f.Preconditions, "不同账户") || strings.Contains(f.Preconditions, "账户不同")
			nowrap := explicitTransferNoWrap(f.Preconditions)
			if !keys || !nowrap {
				out = append(out, "TRANSFER_REVERSE_MOVEMENT_PRECONDITIONS_UNSPECIFIED")
			}
		}
	}
	return out
}

func transferTextChecks(s Snapshot, f Finding) []string {
	out := []string{}
	for _, t := range transfersForFinding(s, f) {
		reason := transferRiskNarrative(t, f.Reason)
		if !hasNegativeTransferNarrative(reason) {
			continue
		}
		from, amount := regexp.QuoteMeta(t.Symbols["sender_balance"]), regexp.QuoteMeta(t.Symbols["amount"])
		funds := regexp.MustCompile(from+`\s*(?:>=|≥)\s*`+amount).MatchString(f.Preconditions) || regexp.MustCompile(`(?:转出|付款|发送).{0,8}余额.{0,8}(?:大于等于|不少于|不低于|>=|≥).{0,8}(?:金额|额度)`).MatchString(f.Preconditions)
		if !funds {
			out = append(out, "TRANSFER_BALANCE_PRECONDITION_UNSPECIFIED:"+t.Symbols["sender_balance"]+">="+t.Symbols["amount"])
		}
		if strings.Contains(reason, "总量守恒") || strings.Contains(reason, "总额不变") {
			keys := regexp.MustCompile(regexp.QuoteMeta(t.Symbols["sender_key"])+`\s*!=\s*`+regexp.QuoteMeta(t.Symbols["receiver_key"])).MatchString(f.Preconditions) || strings.Contains(f.Preconditions, "不同账户") || strings.Contains(f.Preconditions, "账户不同")
			nowrap := strings.Contains(f.Preconditions, "不溢出") || strings.Contains(f.Preconditions, "无溢出") || strings.Contains(f.Preconditions, "不发生回绕")
			if !keys || !nowrap {
				out = append(out, "TRANSFER_CONSERVATION_PRECONDITIONS_UNSPECIFIED")
			}
		}
	}
	return out
}
