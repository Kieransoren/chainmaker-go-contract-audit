package audit

import (
	"regexp"
	"strings"
)

func outcomeScopesEnabled207(s Snapshot) bool {
	return s.outcomeScopes207 && !s.legacyHostValidation && !s.legacyDomainReview && !s.legacyReviewBounds
}

// Each accepted term is tied to the single source-bound write/error-forwarding
// path. This is an assumed local error outcome, never an observed ledger effect.
type SDKOutcomeBinding207 struct {
	Actor         string `json:"actor"`
	SourceDigest  string `json:"source_digest"`
	ForwardFactID string `json:"write_error_forward_fact_id"`
	Field         string `json:"field"`
	Start         int    `json:"start_byte"`
	End           int    `json:"end_byte"`
	Quote         string `json:"quote"`
	Target        string `json:"target"`
	Outcome       string `json:"outcome"`
	Required      bool   `json:"required_success_assumption"`
	Denied        bool   `json:"success_assumption_denied"`
	Scope         string `json:"scope"`
}

var sdkOutcomeTerm207 = regexp.MustCompile(`((?:该)?SDK[ \t]*(?:读写|写入|写调用|写操作)|(?:该)?写入|[A-Za-z_][A-Za-z0-9_]*(?:\(\))?)(?:[ \t]*的)?[ \t]*(?:调用[ \t]*)?(返回[ \t]*(?:非[ \t]*nil|non-nil|nil)(?:[ \t]*(?:错误|error))?|(?:未|没有|不)返回[ \t]*nil|(?:未|没有|不)成功|失败|成功|(?:返回[ \t]*)?(?:的)?(?:error|err)[ \t]*(?:==|!=)[ \t]*nil)`)
var genericSDKTarget207 = regexp.MustCompile(`^(?:该)?(?:SDK(?:读写|写入|写调用|写操作)|写入)$`)
var hypotheticalSDKFailure207 = regexp.MustCompile(`^(?:若|如果|当)`)
var negatedCriticismPrefix207 = regexp.MustCompile(`(?:不能说|不能认为|并非|不是)[^。；;\n]{0,36}$`)
var dottedOutcomeQualifier207 = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:[ \t]*\.[ \t]*[A-Za-z_][A-Za-z0-9_]*)*[ \t]*\.[ \t]*$`)
var sourceSDKAlias207 = regexp.MustCompile(`^return[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\.[ \t]*Instance[ \t]*\.`)
var uncertainOutcomePrefix207 = regexp.MustCompile(`(?:可能|也许|或许|有时|偶尔|未必|不一定)[ \t]*$`)
var outcomePrefixNegative207 = regexp.MustCompile(`(?:不涉及|无需|不需要|无须|不依赖|不要求|不保证|不一定|并非|不是|不能说|不能认为)[ \t]*$`)
var outcomePostDenial207 = regexp.MustCompile(`^(?:这一条件|这个条件|的条件)?(?:不作为|不是|不属于)(?:必要)?(?:前提|条件)`)

func immediateNegation207(prefix string) (negative bool) {
	prefix = strings.TrimRight(prefix, "`\"“「 \t\r\n")
	for i := 0; i < 4; i++ {
		loc := outcomePrefixNegative207.FindStringIndex(prefix)
		if loc == nil {
			return negative
		}
		negative = !negative
		prefix = strings.TrimRight(prefix[:loc[0]], " \t")
	}
	return true // Unbounded negation is not accepted as a success assumption.
}
func sdkOutcomeBindings207(s Snapshot, f Finding) []SDKOutcomeBinding207 {
	if !outcomeScopesEnabled207(s) || f.Category != "CM-G05" || len(f.Preconditions) > 8192 {
		return nil
	}
	relevant := false
	for _, n := range factsFor(s).Numeric {
		relevant = relevant || factOverlaps(f.Evidence, n.Evidence)
	}
	if !relevant {
		return nil
	}
	forwards := writeErrorForwardFacts(s, f)
	if len(forwards) != 1 {
		return nil
	}
	path := forwards[0]
	if path.SourceDigest != s.Digest || ValidateEvidence(s, path.HelperReturn) != nil || ValidateEvidence(s, path.CallerCheck) != nil {
		return nil
	}
	out := []SDKOutcomeBinding207{}
	for _, loc := range sdkOutcomeTerm207.FindAllStringSubmatchIndex(f.Preconditions, 32) {
		target := strings.TrimSuffix(f.Preconditions[loc[2]:loc[3]], "()")
		generic := strings.ReplaceAll(target, " ", "")
		generic = strings.ReplaceAll(generic, "\t", "")
		if target != path.Helper && target != path.Operation && !genericSDKTarget207.MatchString(generic) {
			continue
		}
		qualifier := dottedOutcomeQualifier207.FindString(f.Preconditions[:loc[0]])
		if qualifier != "" {
			alias := sourceSDKAlias207.FindStringSubmatch(path.HelperReturn.Quote)
			q := strings.ReplaceAll(strings.ReplaceAll(qualifier, " ", ""), "\t", "")
			if target != path.Operation || len(alias) != 2 || (q != alias[1]+".Instance." && q != "sdk.Instance.") {
				continue
			}
		}
		if quotedAttributedCriticism207(f.Preconditions, loc[0], loc[1]) || quotedNonAdvice193(f.Preconditions, loc[0], loc[1]) {
			continue
		}
		// Non-nil error handling described under 若/如果 is not a success assumption
		// and does not contradict a separate, explicit nil-success prerequisite.
		term := f.Preconditions[loc[4]:loc[5]]
		compact := strings.ReplaceAll(strings.ReplaceAll(term, " ", ""), "\t", "")
		positive := compact == "成功" || strings.HasPrefix(compact, "返回nil") || strings.Contains(compact, "==nil")
		denied := immediateNegation207(f.Preconditions[:loc[0]])
		after := strings.TrimLeft(f.Preconditions[loc[1]:], "`\"”」 \t")
		denied = denied || outcomePostDenial207.MatchString(after)
		if !positive {
			before := f.Preconditions[:loc[0]]
			if cut := strings.LastIndexAny(before, "。；;\n，,"); cut >= 0 {
				before = before[cut+len(string([]rune(before[cut:])[0])):]
			}
			hypothetical := hypotheticalSDKFailure207.MatchString(strings.TrimSpace(before))
			denied = denied || !hypothetical
		}
		outcome := "NON_NIL_OR_FAILED"
		if positive {
			outcome = "NIL_ERROR_OR_SUCCESS"
		}
		uncertain := uncertainOutcomePrefix207.MatchString(f.Preconditions[:loc[0]])
		out = append(out, SDKOutcomeBinding207{Actor: "HOST_SOURCE_OUTCOME_BINDER", SourceDigest: s.Digest, ForwardFactID: path.ID, Field: "preconditions", Start: loc[0], End: loc[1], Quote: f.Preconditions[loc[0]:loc[1]], Target: target, Outcome: outcome, Required: positive && !denied && !uncertain, Denied: denied, Scope: "Finite source-target-bound wording of an assumed SDK write error outcome. Nil/success is a prerequisite, not evidence of execution, mutation, commit/rollback or whole advice approval."})
	}
	return out
}
func sdkSuccessScope207(s Snapshot, f Finding) (positive, denied bool) {
	for _, b := range sdkOutcomeBindings207(s, f) {
		positive = positive || b.Required
		denied = denied || b.Denied
	}
	return
}

var rangeAdvicePattern207 = regexp.MustCompile("(?:先判断|先检查|判断)[ \\t]*[`]?([A-Za-z0-9_!<>=&|() \\t+*/.%-]{1,512})[`]?[ \\t]*[，,]?[ \\t]*(不满足则|不满足即|不满足时|条件不成立时|条件为假时|越界立即|越界即|条件为真时|条件成立时|为真则|为真时|则)[ \\t]*(?:返回[ \\t]*(?:[A-Za-z_][A-Za-z0-9_]*\\.Error|Error|错误)|拒绝)")

var localCriticism207 = regexp.MustCompile(`^(?:的)?(?:表述|断言|说法|结论|主张)?(?:超出了?(?:顺序)?源码范围|未被(?:源码)?证明|未区分普通(?:非回绕)?分支与(?:机器)?回绕分支|未限定(?:普通)?非回绕分支|不成立|不正确|不符合源码|是错误的?|错误|不能作为(?:既定)?(?:前提|结论))`)

func quotedCriticismScope207(text string, start, end int) (critic, negated bool) {
	if start < 0 || end < start || end > len(text) {
		return false, false
	}
	if critic, negated := attributedQuotedCriticism222(text, start, end); critic {
		return critic, negated
	}
	return priorQuotedCriticismScope207(text, start, end)
}

// Preserve the original grammar when explicitly replaying a pre222 policy.
// The default pipeline enables sdkPaths222; recorded legacy evaluations do not.
func nativeQuotedCriticismForSource222(s Snapshot, text string, start, end int) bool {
	if s.sdkPaths222 {
		return quotedAttributedCriticism207(text, start, end)
	}
	critic, negated := priorQuotedCriticismScope207(text, start, end)
	return critic && !negated
}

func priorQuotedCriticismScope207(text string, start, end int) (critic, negated bool) {
	if start < 0 || end < start || end > len(text) {
		return false, false
	}
	for _, pair := range [][2]string{{"“", "”"}, {"「", "」"}, {"`", "`"}, {"\"", "\""}} {
		open := strings.LastIndex(text[:start], pair[0])
		if open < 0 || start-open > 512 {
			continue
		}
		if pair[0] != pair[1] && strings.LastIndex(text[:start], pair[1]) > open {
			continue
		}
		close := strings.Index(text[end:], pair[1])
		if close < 0 || close > 512 {
			continue
		}
		after := strings.TrimSpace(text[end+close+len(pair[1]):])
		if !localCriticism207.MatchString(after) {
			continue
		}
		before := text[:open]
		if cut := strings.LastIndexAny(before, "。；;\n"); cut >= 0 {
			before = before[cut:]
		}
		return true, negatedCriticismPrefix207.MatchString(before)
	}
	return false, false
}
func quotedAttributedCriticism207(text string, start, end int) bool {
	critic, negated := quotedCriticismScope207(text, start, end)
	return critic && !negated
}
func runtimeAssertion207(s Snapshot, text string, start, end int) bool {
	old := !excludedOccurrence190(text, start, end) && !negatedEventClause189(text, start, end)
	if !outcomeScopesEnabled207(s) {
		return old
	}
	critic, negated := quotedCriticismScope207(text, start, end)
	if critic {
		return negated
	}
	return old
}
func localNativeEqualityScope207(s Snapshot, trace NativeStageTrace196, text string, start, end int) bool {
	if !outcomeScopesEnabled207(s) || start < 0 || end < start || end > len(text) {
		return false
	}
	tail := text[end:]
	if len(tail) > 256 {
		tail = tail[:256]
	}
	tail = strings.TrimLeft(tail, "”」\"` \t")
	symbol := regexp.QuoteMeta(trace.Symbols["A0"])
	condition := `(?:0\s*<=\s*)?(?:A0|` + symbol + `)\s*<\s*(?:math\.)?MaxInt(?:\s*(?:且|并且|&&)\s*(?:各步|本次(?:有符号整数)?运算|自增|后两步)(?:均)?(?:不(?:发生)?|未发生|无)回绕)?`
	return regexp.MustCompile(`^(?:仅在|只在)\s*` + condition + `\s*时成立(?:[，,。；;]|$)`).MatchString(tail)
}
