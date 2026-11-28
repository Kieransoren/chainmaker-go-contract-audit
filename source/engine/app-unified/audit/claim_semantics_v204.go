package audit

import (
	"math/big"
	"regexp"
	"strings"
)

func claimSemanticsEnabled204(s Snapshot) bool {
	return s.claimSemantics204 && claimEvidenceEnabled203(s)
}

var unprovedConcurrencySuffix204 = regexp.MustCompile(`^(?:(?:或|和|与|及|/|、)(?:事务)?(?:回滚|并发|交错执行)(?:语义)?)*(?:语义)?未被(?:源码)?证明`)

func locallyUnprovedConcurrency204(s Snapshot, text string, start, end int) bool {
	if !claimSemanticsEnabled204(s) || start < 0 || end < start || end > len(text) || !unprovedConcurrencySuffix204.MatchString(text[end:]) {
		return false
	}
	for _, double := range []string{"并非", "不是", "不能说", "不代表"} {
		if strings.HasSuffix(text[:start], double) {
			return false
		}
	}
	return true
}

func decimal204(text string) (*big.Int, bool) { return new(big.Int).SetString(text, 10) }

func assertedScope204(pattern *regexp.Regexp, prefix string) bool {
	for _, loc := range pattern.FindAllStringIndex(prefix, 16) {
		before := strings.TrimSpace(prefix[:loc[0]])
		negated := false
		for _, word := range []string{"不满足", "并非", "不是", "不属于", "不能", "不能假定", "不保证"} {
			negated = negated || strings.HasSuffix(before, word)
		}
		if !negated && !excludedOccurrence190(prefix, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

func nativeCaseProves204(item NativeStageCase196, kind string) bool {
	if !item.Parsed || !item.Allows || len(item.Steps) != 3 {
		return false
	}
	a0, ok0 := decimal204(item.A0)
	a1, ok1 := decimal204(item.A1)
	s0, ok2 := decimal204(item.Input.Sender)
	r0, ok3 := decimal204(item.Input.Receiver)
	s1, ok4 := decimal204(item.Sender)
	r1, ok5 := decimal204(item.Receiver)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return false
	}
	switch kind {
	case "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE":
		return strings.HasPrefix(item.Input.ID, "max_") && item.Steps[0].Wrap && item.Steps[1].Wrap && a1.Sign() < 0 && s1.Cmp(s0) < 0 && r1.Cmp(r0) < 0
	case "NATIVE_ZERO_SUM_COUNTEREXAMPLE":
		return a0.Sign() == 0 && s0.Sign() == 0 && r0.Sign() == 0 && a1.Cmp(big.NewInt(1)) == 0 && s1.Cmp(big.NewInt(-1)) == 0 && r1.Cmp(big.NewInt(1)) == 0 && new(big.Int).Add(s0, r0).Cmp(new(big.Int).Add(s1, r1)) == 0
	case "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED":
		return strings.HasPrefix(item.Input.ID, "max_") && item.Steps[0].Wrap && a1.Cmp(new(big.Int).Add(a0, big.NewInt(1))) != 0
	}
	return false
}

func nativeClaimCounterevidence204(s Snapshot, f Finding, basis string) []NativeClaimCounterevidence203 {
	if !claimSemanticsEnabled204(s) || f.Category != "CM-G05" {
		return nil
	}
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}}
	relevant := false
	for _, field := range fields {
		relevant = relevant || len(field.text) <= 8192 && (strings.Contains(field.text, "实际转移") || strings.Contains(field.text, "发送方余额增加") || strings.Contains(field.text, "零金额"))
	}
	if !relevant {
		return nil
	}
	trace := boundNativeClaimTrace203(s, f)
	if trace == nil {
		return nil
	}
	amount := regexp.QuoteMeta(trace.Symbols["A0"])
	ordinary := regexp.MustCompile(`(?:A0|` + amount + `)\s*<\s*(?:math\.)?MaxInt|(?:自增|本次运算)不回绕|普通非回绕分支|除[^。；;]{0,40}回绕边界外`)
	equality := regexp.MustCompile(`实际转移(?:量|金额)?(?:为|是)?\s*(?:(?:原始金额|A0)\s*加\s*(?:一|1)|原始\s*` + amount + `\s*\+\s*1)|实际转移\s*A0\s*\+\s*1`)
	direction := regexp.MustCompile(`(?:导致|使)发送方余额增加[、，,]*(?:接收方余额减少)`)
	zeroSum := regexp.MustCompile(`零金额时[^。；;]{0,80}sender(?:\s*余额)?\s*(?:变为|=)\s*-1[、，,]*receiver(?:\s*余额)?\s*(?:变为|=)\s*1[，,、]*(?:破坏(?:总和|余额)?守恒)`)
	out := []NativeClaimCounterevidence203{}
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		for _, clauseLoc := range identityReferenceClause201.FindAllStringIndex(field.text, -1) {
			clause := field.text[clauseLoc[0]:clauseLoc[1]]
			for _, pattern := range []struct {
				expression *regexp.Regexp
				kind       string
			}{{equality, "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED"}, {direction, "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE"}, {zeroSum, "NATIVE_ZERO_SUM_COUNTEREXAMPLE"}} {
				for _, loc := range pattern.expression.FindAllStringIndex(clause, 16) {
					start, end := clauseLoc[0]+loc[0], clauseLoc[0]+loc[1]
					if excludedOccurrence190(field.text, start, end) || quotedNonAdvice193(field.text, start, end) {
						continue
					}
					if outcomeScopesEnabled207(s) && nativeQuotedCriticismForSource222(s, field.text, start, end) {
						continue
					}
					if pattern.kind == "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED" && localNativeEqualityScope207(s, *trace, field.text, start, end) {
						continue
					}
					prefix := clause[:loc[0]]
					if pattern.kind == "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED" && assertedScope204(ordinary, prefix) {
						continue
					}
					if pattern.kind == "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE" && assertedScope204(regexp.MustCompile(`(?:在|若|仅当)后两步不回绕的假设下[，,]?$`), prefix) {
						continue
					}
					for _, item := range trace.Cases {
						if !nativeCaseProves204(item, pattern.kind) {
							continue
						}
						out = append(out, NativeClaimCounterevidence203{Actor: "HOST_SOURCE_VERIFIER", Version: "source-claim-counterevidence/1.1", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, TraceID: trace.ID, TraceSHA: Hash(JSON(trace)), Evidence: trace.Evidence, Field: field.name, Start: start, End: end, Claim: field.text[start:end], Kind: pattern.kind, Case: item, Scope: "Source-guard-allowed typed conditional arithmetic only. Distinguish signed machine subtraction from unwrapped transfer intuition, and exact amount/nonnegative balances from mathematical total conservation. The actual original field must be corrected. No complete prose, deployed width, SDK effect, ledger commit/rollback or patch approval follows."})
						break
					}
				}
			}
		}
	}
	return out
}
