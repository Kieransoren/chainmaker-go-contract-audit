package audit

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func sdkBindingFixture195(t *testing.T, body, name string) (Snapshot, Finding) {
	t.Helper()
	s := decisionFixture(t, body, false, "")
	a := SourceSDKSuccessPaths194(s)
	s.sdkSuccessPaths194 = &a
	p := pathNamed194(t, s, name)
	f := Finding{Category: "CM-G04", Evidence: p.Operations[0].SDKCall, Reason: "写入错误被丢弃，之后仍可能报告成功。", Preconditions: "写入失败；随后GetState返回nil错误（或返回可读值）。", Suggestion: "检查写入错误并由调用方返回cm.Error；保留GetState的错误处理与返回内容。"}
	return s, f
}
func acceptedSDKBinding195(t *testing.T, s Snapshot, f Finding) CandidateRecord {
	t.Helper()
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "本候选未检查SDK错误；只有后续已检查的SDK操作及其他guard允许继续，才可能达到原Success。"}
	got, e := applyReview(s, []CandidateRecord{{ID: "one", Original: f, Draft: f}}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || len(got) != 1 {
		t.Fatal(got, e)
	}
	return got[0]
}
func bindingMap195(t *testing.T, c CandidateRecord) map[string]interface{} {
	t.Helper()
	var v map[string]interface{}
	if e := json.Unmarshal(JSON(c), &v); e != nil {
		t.Fatal(e)
	}
	b, _ := v["host_sdk_success_preconditions"].(map[string]interface{})
	return b
}
func TestV195SDKHostPreconditionsReadNilIsConjunctiveAndModelTextPreserved(t *testing.T) {
	s, f := sdkBindingFixture195(t, overwriteSDKPath194, "record")
	c := acceptedSDKBinding195(t, s, f)
	b := bindingMap195(t, c)
	if b == nil {
		t.Fatal("source-bound HOST SDK success preconditions missing")
	}
	if b["actor"] != "HOST_SOURCE_VERIFIER" || b["source_digest"] != s.Digest || b["original_model_preconditions"] != f.Preconditions || b["failed_sdk_operation"] != "sdk_1" {
		t.Fatal(b)
	}
	if !reflect.DeepEqual(b["required_nil_sdk_errors"], []interface{}{"sdk_2"}) {
		t.Fatal("read success replaced by an OR-value condition", b)
	}
	text, _ := b["rendered_preconditions"].(string)
	if !strings.Contains(text, "GetState") || !strings.Contains(text, "error == nil") || strings.Contains(text, "或返回可读值") {
		t.Fatal(text)
	}
	if c.Draft.Preconditions != f.Preconditions || c.Proposal == nil || c.Proposal.Patch != nil {
		t.Fatal("original model text was overwritten", c)
	}
}
func TestV195DroppedReadHostPreconditionsRequireEmptyGuardAndBothLaterWrites(t *testing.T) {
	s, f := sdkBindingFixture195(t, droppedReadSDKPath194, "settle")
	c := acceptedSDKBinding195(t, s, f)
	b := bindingMap195(t, c)
	if b == nil || !reflect.DeepEqual(b["required_nil_sdk_errors"], []interface{}{"sdk_2", "sdk_3"}) {
		t.Fatal("two later write errors must BOTH be nil", b)
	}
	guards, _ := b["other_guard_requirements"].([]interface{})
	if len(guards) != 1 || guards[0] != `!(used!="")` {
		t.Fatal("read error does not imply an empty value", b)
	}
	if b["failed_sdk_operation"] != "sdk_1" {
		t.Fatal(b)
	}
}
func TestV195SDKHostBindingNeverBorrowsSafeForeignOrOtherCategoryFacts(t *testing.T) {
	for _, variant := range []string{"foreign_digest", "other_category", "checked_only", "unrelated_evidence"} {
		t.Run(variant, func(t *testing.T) {
			s, f := sdkBindingFixture195(t, overwriteSDKPath194, "record")
			switch variant {
			case "foreign_digest":
				a := *s.sdkSuccessPaths194
				a.SourceDigest = Hash([]byte("other"))
				s.sdkSuccessPaths194 = &a
			case "other_category":
				f.Category = "CM-G02"
			case "checked_only":
				s, f = sdkBindingFixture195(t, strings.Replace(overwriteSDKPath194, `;stored,err`, `;if err!=nil{return cm.Error(err.Error())};stored,err`, 1), "record")
			case "unrelated_evidence":
				f.Evidence = pathNamed194(t, s, "record").Operations[1].SDKCall
			}
			if got := bindingMap195(t, acceptedSDKBinding195(t, s, f)); got != nil {
				t.Fatal("unsupported condition was manufactured", variant, got)
			}
		})
	}
}
func TestV195EquivalentExplicitNilReadErrorsAreAcceptedButFailureOrForeignReadIsNot(t *testing.T) {
	body := `func record(raw string)protogo.Response{_ = save(raw);stored,err:=cm.Instance.GetState("vault","value");if err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(stored))}`
	s := decisionFixture(t, body, false, "")
	fn := decisionFunctions(s)["record"][0]
	f := Finding{Category: "CM-G04", Evidence: fn.unit.evidence(fn.decl), Reason: "写入错误丢弃。", Suggestion: "检查writeValue返回的错误并返回cm.Error。"}
	for _, text := range []string{`写入失败，且随后的GetState返回nil错误。`, `写入失败，且随后的cm.Instance.GetState("vault","value")返回nil错误；若读取失败则返回cm.Error。`, `写入失败且GetState返回的error为nil。`} {
		f.Preconditions = text
		if got := stateSuccessFieldFailures(s, f, ""); len(got) != 0 {
			t.Errorf("equivalent read-success condition refused: %s %v", text, got)
		}
	}
	for _, text := range []string{`写入失败；GetState返回非nil错误仍可成功。`, `写入失败；GetState返回值非空即可。`, `写入失败；不是GetState返回nil错误这一条件。`, `写入失败；GetState失败。其他helper返回nil错误。`} {
		f.Preconditions = text
		if got := stateSuccessFieldFailures(s, f, ""); len(got) == 0 {
			t.Errorf("wrong or unrelated read condition approved: %s", text)
		}
	}
}
func TestV195QuotedOldForwardingErrorIsNotANewAssertion(t *testing.T) {
	body := `func record(raw string)protogo.Response{if err:=save(raw);err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(raw))}`
	s := decisionFixture(t, body, false, "")
	fn := decisionFunctions(s)["record"][0]
	f := Finding{Category: "CM-G04", Evidence: fn.unit.evidence(fn.decl)}
	criticism := `原建议中“保留save中PutState的错误检查”表述与源码不符，需修正为由record检查save返回的错误。`
	if got := reviewBoundFieldFailures(s, f, criticism); hasExplanationCheck189(got, "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE") {
		t.Fatal("attributed source correction was treated as a positive assertion", got)
	}
	if got := reviewBoundFieldFailures(s, f, criticism+`但save中已经检查PutState错误。`); !hasExplanationCheck189(got, "WRITE_ERROR_CHECK_LOCATION_CONTRADICTS_SOURCE") {
		t.Fatal("later positive false assertion was hidden", got)
	}
}
func TestV195SDKConditionBudgetNeverTruncatesRequiredGuards(t *testing.T) {
	name := strings.Repeat("x", 8000)
	body := `func record(` + name + `,value string)protogo.Response{_=cm.Instance.PutState("n","k",value);if ` + name + `==""{return cm.Error("empty")};return cm.Success([]byte(value))}`
	s, f := sdkBindingFixture195(t, body, "record")
	if got := bindingMap195(t, acceptedSDKBinding195(t, s, f)); got != nil {
		t.Fatal("required source guard was silently truncated")
	}
}
func TestV195PrivateOriginal194ControlRetainsItsOldGateBehavior(t *testing.T) {
	s, f := sdkBindingFixture195(t, overwriteSDKPath194, "record")
	s.legacySDKPreconditions195 = true
	if got := bindingMap195(t, acceptedSDKBinding195(t, s, f)); got != nil {
		t.Fatal("new source binding leaked into original194 control")
	}
	body := `func record(raw string)protogo.Response{_ = save(raw);stored,err:=cm.Instance.GetState("vault","value");if err!=nil{return cm.Error(err.Error())};return cm.Success([]byte(stored))}`
	s = decisionFixture(t, body, false, "")
	s.legacySDKPreconditions195 = true
	fn := decisionFunctions(s)["record"][0]
	f = Finding{Category: "CM-G04", Evidence: fn.unit.evidence(fn.decl), Preconditions: "写入失败，且GetState返回nil错误。"}
	if len(stateSuccessFieldFailures(s, f, "")) == 0 {
		t.Fatal("original194 nil-wording gate was silently changed")
	}
}
func TestV195UnifiedReviewEmitsBoundConditionsAndKeepsSemanticApprovalPending(t *testing.T) {
	source, f := sdkBindingFixture195(t, overwriteSDKPath194, "record")
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{SourceDigest: source.Digest, Manifest: source.Manifest, AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source), SDKSuccessPaths: source.sdkSuccessPaths194, Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED"}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		candidate := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		plan, ok := candidate["host_sdk_precondition_plan"].(map[string]interface{})
		if !ok || plan["actor"] != "HOST_SOURCE_VERIFIER" {
			t.Fatal("host source policy absent from actual model view", candidate)
		}
		*out.(*ReviewOutput) = ReviewOutput{Decisions: []ReviewDecision{{ID: candidate["candidate_id"].(string), Disposition: "accept", Basis: "源码写入错误未检查；只有后续GetState成功时才到达Success。"}}}
		return Usage{Requests: 1}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if e := qualityStage(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if calls != 1 || len(s.r.Findings) != 1 || len(s.r.Quality.Candidates) != 1 {
		t.Fatal("unexpected extra model step", calls, s.r)
	}
	c := s.r.Quality.Candidates[0]
	if c.SDKPreconditionBinding == nil || s.r.Findings[0].Preconditions != c.SDKPreconditionBinding.Text || c.Draft.Preconditions != f.Preconditions {
		t.Fatal("final/original condition attribution lost", c, s.r.Findings)
	}
	if s.r.Gate != "REVIEW_REQUIRED" || s.r.Quality.Semantics != "UNREVIEWED" || s.r.Quality.FixVerification != "NOT_TESTED" || s.r.Quality.SourceExecuted {
		t.Fatal("source facts promoted to semantic/patch approval", s.r.Quality)
	}
}
