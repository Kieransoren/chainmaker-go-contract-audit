package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV186DiscardedErrorAdviceCannotPreserveANonexistentCheck(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := responseFixture185(t, responseCaller185, helper, nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal(flows)
	}
	f := Finding{Category: "CM-G03", Evidence: flows[0].CallerDefinition, Reason: "历史值被拼接。", Suggestion: "删除历史，并保留persist的错误处理及向上传播。"}
	if got := responsePayloadFieldFailures(s, f, ""); !strings.Contains(string(JSON(got)), "RESPONSE_DISCARDED_ERROR_CHECK_NOT_PRESENT") {
		t.Fatal("nonexistent error check preserved", got)
	}
	f.Suggestion = "删除历史，并在persist新增PutState错误检查，错误时返回cm.Error，成功才返回cm.Success。"
	if got := responsePayloadFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal("adding the absent error check rejected", got)
	}
	if got := responsePayloadFieldFailures(s, f, "persist中已经检查写入错误。"); len(got) == 0 {
		t.Fatal("false review basis escaped source bound")
	}
}

func TestV186LegacyAndEqualPayloadSequenceRemainIndependent(t *testing.T) {
	s := responseFixture185(t, responseCaller185, responseHelper185, nil)
	flows := SourceResponsePayloadFlows(s)
	before := SourceStringSequences(s)
	if len(flows) != 1 || flows[0].SuccessKind != "HELPER_PARAMETER" || len(before) != 1 {
		t.Fatal(flows, before)
	}
	s.legacyResponsePayloads = true
	s.decisionProofs = buildDecisionProofs(s)
	if len(SourceResponsePayloadFlows(s)) != 0 || responsePayloadPrompt(s, "original") != "original" || string(JSON(before)) != string(JSON(SourceStringSequences(s))) {
		t.Fatal("legacy payload toggle altered prior sequence proof")
	}
}

func TestV186PayloadFactBudgetAndAmbiguousCallerAreUnknown(t *testing.T) {
	for name, caller := range map[string]string{
		"callback":          strings.Replace(responseCaller185, "captured:=history", "captured:=readOther()", 1),
		"branch":            strings.Replace(responseCaller185, "captured:=history", "if raw==\"x\"{history=raw};captured:=history", 1),
		"selector-argument": strings.Replace(responseCaller185, "persist(value)", "persist(other.value)", 1),
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, caller, responseHelper185, nil)
			if fs := SourceResponsePayloadFlows(s); len(fs) != 0 {
				t.Fatal("unknown caller treated as closed", fs)
			}
		})
	}
	helper := strings.Replace(responseHelper185, "[]byte(value)", `[]byte("`+strings.Repeat("x", 4097)+`")`, 1)
	s := responseFixture185(t, responseCaller185, helper, nil)
	if fs := SourceResponsePayloadFlows(s); len(fs) != 0 {
		t.Fatal("unbounded literal accepted")
	}
}

func TestV186ProductionRunIncludesSourceFactsWithoutExecutingUpload(t *testing.T) {
	s := responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	dir := t.TempDir()
	for _, f := range s.Manifest.Files {
		p := filepath.Join(dir, f.Path)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, f.Data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	r, err := Run(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "payload-source", Mode: "audit", Model: ModelConfig{Kind: "mock"}})
	if err != nil || len(r.Quality.ResponsePayloads) != 1 || r.Quality.ResponsePayloads[0].SuccessLiteral == nil || *r.Quality.ResponsePayloads[0].SuccessLiteral != "accepted" || r.Quality.SourceExecuted || len(r.Quality.Calls) != 0 || r.Gate != "REVIEW_REQUIRED" || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("source facts lost or auto-approved", err, r.Quality)
	}
}

func TestV186PayloadFactSeparatesConstantSuccessFromWrite(t *testing.T) {
	s := responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal("missing different-payload source fact", flows)
	}
	f := flows[0]
	if f.Version != "source-response-payload-flow/1.0" || f.ID == "" || f.SourceDigest != s.Digest || f.SDKErrorMode != "CHECKED_REJECT" || f.SuccessKind != "STRING_LITERAL" || f.SuccessLiteral == nil || *f.SuccessLiteral != "accepted" || f.ErrorReturn == nil {
		t.Fatal("write, error and response conflated", f)
	}
	for _, e := range []Evidence{f.CallerDefinition, f.CallerArgument, f.Call, f.Write, *f.ErrorReturn, f.SuccessReturn} {
		if ValidateEvidence(s, e) != nil {
			t.Fatal("unbound fact evidence", e)
		}
	}
	if len(SourceStringSequences(s)) != 0 {
		t.Fatal("different response falsely admitted to old equal-payload interpreter")
	}
}

func TestV186BasisOnlyValidationMustNotRequireAnAdviceField(t *testing.T) {
	s := responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal(flows)
	}
	// applyReview uses a basis-only Finding for factual/error-location checks.
	// A complete suggestion is validated in its original finding, not here.
	f := Finding{Category: "CM-G03", Evidence: flows[0].CallerDefinition, Reason: "persist实际固定成功返回accepted。"}
	if failures := reviewBoundFieldFailures(s, f, ""); len(failures) != 0 {
		t.Fatal("basis-only wrapper incorrectly requires advice", failures)
	}
}

func TestV186PayloadFactDistinguishesDiscardedError(t *testing.T) {
	helper := `func persist(value string)protogo.Response{_ = cm.Instance.PutState("receipts","item",value);return cm.Success([]byte(value))}`
	s := responseFixture185(t, responseCaller185, helper, nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 || flows[0].SDKErrorMode != "DISCARDED" || flows[0].ErrorReturn != nil || flows[0].SuccessKind != "HELPER_PARAMETER" || flows[0].SuccessLiteral != nil {
		t.Fatal("discarded SDK error falsely checked", flows)
	}
	if len(SourceStringSequences(s)) != 0 {
		t.Fatal("unchecked write falsely accepted by checked sequence proof")
	}
}

func TestV186ConstantResponseCoverageFailsIncompleteAdvice(t *testing.T) {
	s := responseFixture185(t, responseCaller185, strings.Replace(responseHelper185, "[]byte(value)", `[]byte("accepted")`, 1), nil)
	flows := SourceResponsePayloadFlows(s)
	if len(flows) != 1 {
		t.Fatal(flows)
	}
	f := Finding{Category: "CM-G03", Evidence: flows[0].CallerDefinition, Reason: "历史进入写值。", Preconditions: "共享实例且PutState成功。", Suggestion: "令value:=raw，返回persist(value)，保留SDK错误检查即可原样写入并返回本次输入。"}
	checks := responsePayloadFieldFailures(s, f, "")
	joined := string(JSON(checks))
	if !strings.Contains(joined, "RESPONSE_CONSTANT_SUCCESS_PAYLOAD_UNMENTIONED") || !strings.Contains(joined, "RESPONSE_SUCCESS_PAYLOAD_ADVICE_UNADDRESSED") {
		t.Fatal("incomplete return repair accepted", checks)
	}
	f.Reason += "persist实际固定成功返回accepted。"
	f.Suggestion = "删除历史依赖令value:=raw，并将persist的sdk.Success载荷修改为[]byte(value)，保留PutState错误检查。"
	if got := responsePayloadFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal("explicit write/return repair rejected", got)
	}
	f.Suggestion = "业务声明允许固定accepted确认：删除历史拼接，仅持久化raw，保留sdk.Success的accepted载荷。"
	if got := responsePayloadFieldFailures(s, f, ""); len(got) != 0 {
		t.Fatal("explicitly permitted ack discussion rejected", got)
	}
}

func TestV186PayloadFactsRejectUnsupportedOrShadowedHelpers(t *testing.T) {
	for name, helper := range map[string]string{
		"transformed-write":   strings.Replace(responseHelper185, `"item",value`, `"item","prefix"+value`, 1),
		"transformed-success": strings.Replace(responseHelper185, "[]byte(value)", `[]byte("prefix"+value)`, 1),
		"dynamic-key":         strings.Replace(responseHelper185, `"item",value`, `value,value`, 1),
		"extra-write":         strings.Replace(responseHelper185, "return cm.Success", `cm.Instance.PutState("x","y",value);return cm.Success`, 1),
		"arbitrary-error":     strings.Replace(responseHelper185, "cm.Error(err.Error())", `cm.Error("failed")`, 1),
		"recursive":           `func persist(value string)protogo.Response{return persist(value)}`,
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, responseCaller185, helper, nil)
			if fs := SourceResponsePayloadFlows(s); len(fs) != 0 {
				t.Fatal("unsupported payload proof", fs)
			}
		})
	}
	for name, extra := range map[string]string{
		"valid-nil-shadow": `package p;import "errors";var nil error=errors.New("sentinel")`,
		"byte-shadow":      `package p;type byte int16`,
		"function-shadow":  `package p;var persist=func(x string)string{return x}`,
	} {
		t.Run(name, func(t *testing.T) {
			s := responseFixture185(t, responseCaller185, responseHelper185, map[string]string{"extra.go": extra})
			if fs := SourceResponsePayloadFlows(s); len(fs) != 0 {
				t.Fatal("shadowed payload fact", fs)
			}
		})
	}
}
