package audit

import (
	"go/ast"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type WriteErrorForwardFact struct {
	ID           string   `json:"fact_id"`
	SourceDigest string   `json:"source_digest"`
	Caller       string   `json:"caller"`
	Helper       string   `json:"helper"`
	Operation    string   `json:"sdk_operation"`
	HelperReturn Evidence `json:"helper_return"`
	CallerCheck  Evidence `json:"caller_error_check"`
	Scope        string   `json:"scope"`
}
type boundForwardFact struct {
	fact   WriteErrorForwardFact
	caller Evidence
}
type reviewBoundIndex struct{ forwards []boundForwardFact }

// One uniquely resolved package helper returns a versioned SDK write error;
// this actual caller statement rejects that returned error. No arbitrary call
// graph, receiver resolution, execution, rollback or deployment proof is added.
func buildReviewBounds(s Snapshot) *reviewBoundIndex {
	index := &reviewBoundIndex{}
	if s.legacyReviewBounds || s.legacyDomainReview {
		return index
	}
	ref := sdkReference(s)
	if ref.Status != "DECLARED_VERSION_MATCH" {
		return index
	}
	functions := decisionFunctions(s)
	names := []string{}
	for n := range functions {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		fs := functions[name]
		if len(fs) != 1 {
			continue
		}
		caller := fs[0]
		for _, stmt := range caller.decl.Body.List {
			call, ok := checkedCall(stmt, caller.unit)
			if !ok || call.Ellipsis.IsValid() {
				continue
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || !constrainedWrite(call, caller.unit, functions, ref) {
				continue
			}
			helpers := functions[id.Name]
			if len(helpers) != 1 {
				continue
			}
			helper := helpers[0]
			ret := helper.decl.Body.List[0].(*ast.ReturnStmt)
			sdkCall := ret.Results[0].(*ast.CallExpr)
			f := WriteErrorForwardFact{SourceDigest: s.Digest, Caller: name, Helper: id.Name, Operation: sdkCallName(sdkCall, helper.unit.imports), HelperReturn: helper.unit.evidence(ret), CallerCheck: caller.unit.evidence(stmt), Scope: "This helper has a single return forwarding the SDK write error; it does not inspect that error. The shown caller checks it and returns sdk.Error on non-nil. Argument side effects, other paths, write success, chain commit/rollback and runtime concurrency are not proved."}
			f.ID = "wf_" + Hash([]byte("write-error-forwarding/1.0\x00" + s.Digest + "\x00" + string(JSON(f))))[:32]
			index.forwards = append(index.forwards, boundForwardFact{f, caller.unit.evidence(caller.decl)})
		}
	}
	return index
}

func writeErrorForwardFacts(s Snapshot, f Finding) []WriteErrorForwardFact {
	if s.legacyReviewBounds || s.legacyDomainReview {
		return nil
	}
	index := s.reviewBounds
	if index == nil {
		index = buildReviewBounds(s)
	}
	out := []WriteErrorForwardFact{}
	for _, x := range index.forwards {
		bound := factOverlaps(f.Evidence, x.caller) || factOverlaps(f.Evidence, x.fact.HelperReturn)
		if !bound && f.Category == "CM-G03" {
			for _, c := range decisionConstraints(s, f) {
				if c.ZeroValue != nil && factOverlaps(c.Evidence, x.caller) && factOverlaps(c.Operation, x.fact.CallerCheck) {
					bound = true
				}
			}
		}
		if bound {
			out = append(out, x.fact)
		}
	}
	return out
}

func compactEmptyValue(f *EmptyStringValueFact) string {
	parts := []string{}
	if f.Prefix != "" {
		parts = append(parts, strconv.Quote(f.Prefix))
	}
	parts = append(parts, f.Raw)
	if f.Suffix != "" {
		parts = append(parts, strconv.Quote(f.Suffix))
	}
	return strings.Join(parts, "+")
}

var assertedSDKConcurrency = regexp.MustCompile(`(?:合约SDK|SDK|虚拟机|运行时|VM)(?:(?:的)?(?:执行模型|执行机制|调用模型))?(?:采用了?|遵循|使用|是|为|的)?(?:单线程|保证串行|保证顺序|必然串行)`)

// A small explicit-quotation exemption. Criticism of an old statement is not
// a new assertion. A separate later positive occurrence is checked again.
func attributedBoundsCriticism(text string, start, end int) bool {
	return attributedBoundsCriticismConfigured(text, start, end, true)
}

func attributedBoundsCriticismConfigured(text string, start, end int, extended bool) bool {
	for _, q := range [][2]string{{"“", "”"}, {"「", "」"}} {
		open := strings.LastIndex(text[:start], q[0])
		if open < 0 || start-open > 512 {
			continue
		}
		if strings.LastIndex(text[:start], q[1]) > open {
			continue
		}
		close := strings.Index(text[end:], q[1])
		if close < 0 || close > 512 {
			continue
		}
		after := strings.TrimSpace(text[end+close+len(q[1]):])
		if extended {
			for _, negative := range []string{"表述有误", "说法有误", "描述有误"} {
				if strings.HasPrefix(after, negative) {
					return true
				}
			}
			claim := text[open : end+close+len(q[1])]
			correction := regexp.MustCompile(`^[，,]?但([A-Za-z_][A-Za-z0-9_]*)(?:函数)?(?:仅|只是)(?:单次)?(?:转发|返回)`)
			if m := correction.FindStringSubmatch(after); len(m) == 2 && strings.Contains(claim, m[1]+"中") {
				return true
			}
		}
		for _, negative := range []string{"不准确", "不符合源码", "并不成立", "是错误", "不成立", "没有证据", "缺乏证据"} {
			if strings.HasPrefix(after, negative) {
				return true
			}
		}
	}
	return false
}

func explicitConcurrencyUncertainty(text string, start, end int) bool {
	before := text[:start]
	after := text[end:]
	for _, word := range []string{"未验证", "尚未验证", "未证明", "不保证", "不能保证", "未知是否", "不假设", "假设", "若", "如果", "仅假定"} {
		if strings.HasSuffix(before, word) {
			return true
		}
	}
	for _, word := range []string{"未验证", "未被验证", "尚未验证", "没有证据", "缺乏证据"} {
		if strings.HasPrefix(after, word) {
			return true
		}
	}
	return false
}

func reviewBoundFieldFailures(s Snapshot, f Finding, basis string) []RepairFieldFailure {
	if s.legacyReviewBounds || s.legacyDomainReview {
		return nil
	}
	out := responseExplanationFieldFailures189(s, f, basis)
	out = append(out, semanticGuardFailures218(s, f, basis)...)
	out = append(out, sourceSDKDependencyFailures216(s, f, basis)...)
	out = append(out, environmentNormalizationFailures216(s, f, basis)...)
	out = append(out, runtimeAssumptionFieldFailures214(s, f, basis)...)
	out = append(out, identityLiteralFieldFailures213(s, f)...)
	out = append(out, sdkErrorEffectFieldFailures211(s, f, basis)...)
	out = append(out, fieldSemanticFailures208(s, f, basis)...)
	out = append(out, adviceToolFieldFailures206(s, f, basis)...)
	out = append(out, identityAdviceFieldFailures200(s, f, basis)...)
	out = append(out, identityReferenceFieldFailures201(s, f, basis)...)
	out = append(out, identityPredicateFieldFailures202(s, f, basis)...)
	out = append(out, claimEvidenceFieldFailures203(s, f, basis)...)
	out = append(out, sourceAssertionFailures192(s, f, basis)...)
	if returnTopicQualityEnabled190(s) {
		for _, flow := range responsePayloadsForFinding(s, f) {
			for _, failure := range discardedErrorTextFailures190(flow, f.Reason, f.Preconditions, f.Suggestion, basis) {
				if failure.Check == "RESPONSE_ERROR_JUDGMENT_EVENT_NOT_PRESENT" {
					out = append(out, failure)
				}
			}
		}
	}
	flows := writeErrorForwardFacts(s, f)
	for _, v := range []struct{ field, text string }{{"reason", f.Reason}, {"preconditions", f.Preconditions}, {"suggestion", f.Suggestion}, {"basis", basis}} {
		text := strings.NewReplacer(" ", "", "`", "", "\t", "").Replace(v.text)
		if f.Category == "CM-G03" {
			for _, loc := range assertedSDKConcurrency.FindAllStringIndex(text, -1) {
				unsupported := !attributedBoundsCriticismConfigured(text, loc[0], loc[1], !s.legacySemanticBounds) && !explicitConcurrencyUncertainty(text, loc[0], loc[1])
				if !s.legacyReturnContracts {
					unsupported = unsupportedConcurrencyOccurrence187(s, text, loc[0], loc[1])
				}
				if unsupported {
					out = append(out, RepairFieldFailure{v.field, "SDK_CONCURRENCY_MODEL_NOT_VERIFIED", v.text})
				}
			}
		}
		for _, flow := range flows {
			pattern := regexp.MustCompile(regexp.QuoteMeta(flow.Helper) + `(?:函数)?(?:中|内)(?:(?:已经|已)?(?:检查|处理|捕获|判断)|(?:SDK\.)?(?:Instance\.)?` + regexp.QuoteMeta(flow.Operation) + `(?:的)?错误(?:检查|处理))`)
			for _, loc := range pattern.FindAllStringIndex(text, -1) {
				if !attributedBoundsCriticismConfigured(text, loc[0], loc[1], !s.legacySemanticBounds) && !quotedForwardCriticism195(s, text, loc[0], loc[1]) && (s.legacyAttributedCorrection || !attributedForwardingCorrection(text, loc[0], loc[1], flow)) && !sourceForwardingCriticism224(s, text, loc[0], loc[1], flow) {
					out = append(out, RepairFieldFailure{v.field, "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE", v.text})
				}
			}
		}
	}
	return out
}

const reviewBoundsContract = ` SOURCE REVIEW BOUNDS: bound write_error_forwarding facts distinguish a helper's single return of an SDK error from the caller's actual error check. Name the actual caller when locating checks; forwarding is not an internal check. These wf_ context facts are NOT eligible claims.fact_id: use only the candidate's required_claim_facts, or claims:[] if empty. Source statement order alone does not establish an SDK single-thread or transaction rollback guarantee. Scope sequential reasoning explicitly as an assumption, without asserting a deployment model. For bound empty string value cases, state the supplied value expression in final reason or preconditions; it describes the empty-prior branch, not whether that branch violates business policy. A previous successful call does not imply a nonempty input. `
