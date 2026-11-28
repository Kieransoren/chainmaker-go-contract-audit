package audit

import (
	"go/ast"
	"regexp"
	"sort"
	"strings"
)

type NativeClaimCounterevidence203 struct {
	Actor           string             `json:"actor"`
	Version         string             `json:"version"`
	SourceDigest    string             `json:"source_digest"`
	SDKInterfaceSHA string             `json:"sdk_interface_sha256"`
	TraceID         string             `json:"trace_id"`
	TraceSHA        string             `json:"trace_sha256"`
	Evidence        Evidence           `json:"function_evidence"`
	Field           string             `json:"field"`
	Start           int                `json:"claim_start_byte"`
	End             int                `json:"claim_end_byte"`
	Claim           string             `json:"claim"`
	Kind            string             `json:"check"`
	Case            NativeStageCase196 `json:"conditional_source_case"`
	Scope           string             `json:"scope"`
}

var nativeClaimScreen203 = regexp.MustCompile(`实际转移|A1\s*=|触发不一致|金额偏差`)
var claimNegative203 = regexp.MustCompile(`不(?:是|为|一概|总是)|并非|不能|不应|不需要|无需|无须`)

func claimEvidenceEnabled203(s Snapshot) bool {
	return s.claimEvidence203 && !s.legacyReviewBounds && !s.legacyDomainReview
}

// Rebuild the restricted trace and compare its complete typed cached record.
// No contract compilation/execution or trust in a model-supplied trace.
func boundNativeClaimTrace203(s Snapshot, f Finding) *NativeStageTrace196 {
	if !claimEvidenceEnabled203(s) || f.Category != "CM-G05" || s.nativeStages196 == nil || ValidateEvidence(s, f.Evidence) != nil {
		return nil
	}
	fresh := SourceNativeStages196(s)
	if fresh.Status != "BOUNDED_SOURCE_ANALYSIS_ONLY" || fresh.SourceDigest != s.Digest || !nativeAnalysesEquivalent199(fresh, *s.nativeStages196) {
		return nil
	}
	var chosen *NativeStageTrace196
	for i := range fresh.Traces {
		trace := &fresh.Traces[i]
		matched := false
		for _, stage := range trace.Stages {
			matched = matched || factOverlaps(f.Evidence, stage.Evidence)
		}
		if !matched {
			continue
		}
		if chosen != nil || len(trace.Stages) != 3 || len(trace.SDKCalls) != 5 || ValidateEvidence(s, trace.Evidence) != nil {
			return nil
		}
		for _, stage := range trace.Stages {
			if ValidateEvidence(s, stage.Evidence) != nil {
				return nil
			}
		}
		for _, guard := range trace.Guards {
			if ValidateEvidence(s, guard.Evidence) != nil {
				return nil
			}
		}
		for _, call := range trace.SDKCalls {
			if ValidateEvidence(s, call) != nil {
				return nil
			}
		}
		chosen = trace
	}
	return chosen
}

func nativeClaimCounterevidence203(s Snapshot, f Finding, basis string) []NativeClaimCounterevidence203 {
	if !claimEvidenceEnabled203(s) || f.Category != "CM-G05" {
		return nil
	}
	extended := nativeClaimCounterevidence204(s, f, basis)
	fields := []struct{ name, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"basis", basis}}
	relevant := false
	for _, field := range fields {
		relevant = relevant || len(field.text) <= 8192 && nativeClaimScreen203.MatchString(field.text)
	}
	if !relevant {
		return extended
	}
	trace := boundNativeClaimTrace203(s, f)
	if trace == nil {
		return nil
	}
	amount := `(?:A0|` + regexp.QuoteMeta(trace.Symbols["A0"]) + `)`
	equality := regexp.MustCompile(`(?:实际转移(?:量|金额)(?:一概|总|始终|恒|都|均)?(?:为|是|变为|变成)?\s*(?:原始金额|A0)\s*\+\s*1|实际转移金额比(?:声明|原始)金额多\s*1|A1\s*=\s*` + amount + `\s*\+\s*1)`)
	necessity := regexp.MustCompile(`(?:触发(?:不一致|金额偏差)|(?:金额|转移)(?:不一致|偏差))(?:必须|需要|需|要求|仅当)\s*` + amount + `\s*>=\s*1`)
	qualified := regexp.MustCompile(amount + `\s*<\s*(?:math\.)?MaxInt|(?:自增|本次运算)不回绕|非最大(?:值|金额)`)
	out := extended
	for _, field := range fields {
		if len(field.text) > 8192 {
			continue
		}
		for _, clauseLoc := range identityReferenceClause201.FindAllStringIndex(field.text, -1) {
			clause := field.text[clauseLoc[0]:clauseLoc[1]]
			for _, pattern := range []struct {
				expression        *regexp.Regexp
				check, casePrefix string
			}{{equality, "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED", "max_"}, {necessity, "NATIVE_AMOUNT_POSITIVE_NECESSITY_COUNTEREXAMPLE", "zero_"}} {
				for _, loc := range pattern.expression.FindAllStringIndex(clause, 16) {
					start, end := clauseLoc[0]+loc[0], clauseLoc[0]+loc[1]
					if excludedOccurrence190(field.text, start, end) || quotedNonAdvice193(field.text, start, end) || claimNegative203.MatchString(clause[loc[0]:loc[1]]) {
						continue
					}
					if outcomeScopesEnabled207(s) && nativeQuotedCriticismForSource222(s, field.text, start, end) {
						continue
					}
					if pattern.casePrefix == "max_" && localNativeEqualityScope207(s, *trace, field.text, start, end) {
						continue
					}
					if pattern.casePrefix == "max_" && qualified.MatchString(clause[:loc[0]]) {
						continue
					}
					for _, item := range trace.Cases {
						if !strings.HasPrefix(item.Input.ID, pattern.casePrefix) || !item.Parsed || !item.Allows || len(item.Steps) != 3 {
							continue
						}
						if pattern.casePrefix == "max_" && (!item.Steps[0].Wrap || item.Steps[0].Mathematical == item.A1) {
							continue
						}
						if pattern.casePrefix == "zero_" && (item.A0 != "0" || item.A1 == "0") {
							continue
						}
						out = append(out, NativeClaimCounterevidence203{Actor: "HOST_SOURCE_VERIFIER", Version: "source-claim-counterevidence/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, TraceID: trace.ID, TraceSHA: Hash(JSON(trace)), Evidence: trace.Evidence, Field: field.name, Start: start, End: end, Claim: field.text[start:end], Kind: pattern.check, Case: item, Scope: "Conditional source arithmetic, source guards and successful SDK returns only. A mathematical A0+1 interpretation requires an ordinary nonwrapping branch; machine addition must state wrap semantics. A source-allowed zero case refutes a positive-amount necessary condition for amount discrepancy. The supplied case does not prove whole prose, deployed width, business authority, actual ledger effects or a tested patch. Correct this original field, not only HOST text or adjacent advice."})
						break
					}
				}
			}
		}
	}
	return out
}

// An unquoted natural-language abbreviation is ambiguity, not a false literal.
func identityProseUnresolved203(s Snapshot, f Finding, basis string) []IdentityUnresolvedReference202 {
	if !claimEvidenceEnabled203(s) || !identityReferenceEnabled201(s) || f.Category != "CM-G06" || len(s.Policy.Callers) != 0 {
		return nil
	}
	guard, ok := boundIdentityGuard200(s, f)
	if !ok || len(guard.values) != 2 {
		return nil
	}
	names := []string{"公钥", "组织"}
	for name := range guard.values {
		names = append(names, regexp.QuoteMeta(name))
	}
	sort.Strings(names)
	pattern := regexp.MustCompile(`(` + strings.Join(names, "|") + `)\s*(?:不等于|等于|为|与)\s*([A-Za-z0-9_+/=-]+(?:\.\.\.|…))`)
	out := []IdentityUnresolvedReference202{}
	for _, field := range []struct{ name, text string }{{"preconditions", f.Preconditions}, {"basis", basis}} {
		if len(field.text) > 8192 {
			continue
		}
		for _, loc := range pattern.FindAllStringSubmatchIndex(field.text, 16) {
			start, end := loc[0], loc[1]
			if !identityAtomBoundary202(field.text, start) && !strings.HasPrefix(field.text[start:], "公钥") && !strings.HasPrefix(field.text[start:], "组织") {
				continue
			}
			clauseStart := 0
			for _, c := range identityReferenceClause201.FindAllStringIndex(field.text, -1) {
				if c[0] <= start && end <= c[1] {
					clauseStart = c[0]
					break
				}
			}
			if identitySample202.MatchString(field.text[clauseStart:start]) || excludedOccurrence190(field.text, start, end) || quotedNonAdvice193(field.text, start, end) {
				continue
			}
			alias := field.text[loc[4]:loc[5]]
			definition := regexp.MustCompile(regexp.QuoteMeta(alias) + `["”]?\s*(?:仅为缩写[，,]?\s*)?(?:表示|指的是|指代|代指|指)\s*源码(?:配置的?|中的?)?完整(公钥|组织值|身份值|配置值)`)
			definitions := definition.FindAllStringSubmatch(field.text, 2)
			kind := identityProseKind203(s, guard, field.text[loc[2]:loc[3]])
			if len(definitions) == 1 && kind != "" && definitions[0][1] == kind {
				continue
			}
			out = append(out, IdentityUnresolvedReference202{Actor: "HOST_SOURCE_VERIFIER", Version: "source-identity-prose-reference/1.0", SourceDigest: s.Digest, SDKInterfaceSHA: sdkReference(s).InterfaceSHA, Evidence: guard.evidence, Field: field.name, Start: start, End: end, Claim: field.text[start:end], SourceValues: guard.values, Scope: "Unquoted natural-language equality reference with ellipsis has no explicit full-source binding. This is unresolved shorthand, not a concrete literal mismatch or an exploit proof. Use the configured complete source reference or define that alias unambiguously. Chosen examples and attributed criticism are separate; preserve read errors and before-write rejection."})
		}
	}
	return out
}

func identityProseKind203(s Snapshot, guard identityGuard200, name string) string {
	if name == "公钥" {
		return "公钥"
	}
	if name == "组织" {
		return "组织值"
	}
	functions := decisionFunctions(s)[guard.name]
	if len(functions) != 1 {
		return ""
	}
	fn := functions[0]
	for _, stmt := range fn.decl.Body.List {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 2 || len(a.Rhs) != 1 {
			continue
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		call, callOK := a.Rhs[0].(*ast.CallExpr)
		if !ok || !callOK || id.Name != name {
			continue
		}
		switch sdkCallName(call, fn.unit.imports) {
		case "GetSenderPk":
			return "公钥"
		case "GetSenderOrgId":
			return "组织值"
		}
	}
	return ""
}

func claimEvidenceFieldFailures203(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	out := []RepairFieldFailure{}
	seen := map[string]bool{}
	add := func(field, check string) {
		if seen[field+check] {
			return
		}
		seen[field+check] = true
		text := basis
		switch field {
		case "reason":
			text = f.Reason
		case "preconditions":
			text = f.Preconditions
		}
		out = append(out, RepairFieldFailure{field, check, text})
	}
	for _, w := range nativeClaimCounterevidence203(s, f, basis) {
		add(w.Field, w.Kind)
	}
	for _, w := range identityProseUnresolved203(s, f, basis) {
		add(w.Field, "SOURCE_IDENTITY_PROSE_REFERENCE_UNRESOLVED")
	}
	return out
}
