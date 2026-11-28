package audit

import (
	"context"
	"math"
	"strings"
	"testing"
)

func semanticsFixture204(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	s, f := nativeClaimFixture203(t)
	s.claimSemantics204 = true
	return s, f
}

func TestV204CoordinatedUnprovedSemanticsIsNotAPositiveGuarantee(t *testing.T) {
	s, f := semanticsFixture204(t)
	f.Category = "CM-G03"
	for _, text := range []string{
		"SDK单线程或事务回滚语义未被源码证明，不能据此认定当前顺序路径存在缺陷。",
		"SDK单线程语义未被源码证明。",
	} {
		f.Reason = text
		if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SDK_CONCURRENCY_MODEL_NOT_VERIFIED") {
			t.Fatal("explicit local lack of proof was mistaken for a guarantee", text)
		}
	}
}

func TestV204NegativeAmountDoesNotProveSenderIncrease(t *testing.T) {
	s, f := semanticsFixture204(t)
	f.Reason = "当原始amount为MaxInt时，A1回绕为MinInt，导致发送方余额增加、接收方余额减少，方向反转。"
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE") {
		t.Fatal("guard-allowed signed subtraction was interpreted as unwrapped inverse transfer")
	}
}

func TestV204ConcreteZeroWritesKeepSumButViolateOtherInvariants(t *testing.T) {
	s, f := semanticsFixture204(t)
	f.Reason = "零金额时实际转移1，sender变为-1、receiver变为1，破坏守恒。"
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_ZERO_SUM_COUNTEREXAMPLE") {
		t.Fatal("zero-case amount/balance defects were conflated with total conservation")
	}
}

func TestV204ObservedEqualityWordingRequiresMachineScope(t *testing.T) {
	s, f := semanticsFixture204(t)
	for _, text := range []string{
		"实际转移量为原始金额加一。",
		"因此实际转移金额为原始 amount+1。",
		"因此实际转移 A0+1 而非 A0。",
	} {
		f.Reason = text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
			t.Fatal("actual new equality grammar bypassed source counterevidence", text)
		}
	}
}

func TestV204PositiveGuaranteesAndDistinctNumericClaimsRemainSeparate(t *testing.T) {
	s, f := semanticsFixture204(t)
	f.Category = "CM-G03"
	for _, text := range []string{
		"SDK单线程。",
		"SDK单线程未被源码证明，但SDK保证串行。",
		"SDK单线程语义不是未被源码证明。",
		"并非SDK单线程语义未被源码证明。",
	} {
		f.Reason = text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SDK_CONCURRENCY_MODEL_NOT_VERIFIED") {
			t.Fatal("unsupported positive/double negative was exempted", text)
		}
	}
	f.Category = "CM-G05"
	for _, text := range []string{
		"并非导致发送方余额增加、接收方余额减少。",
		"“导致发送方余额增加、接收方余额减少”不符合源码，应使用机器回绕案例。",
		"零金额时sender变为-1、receiver变为1，数学总和仍为0，但违反精确金额和非负余额约束。",
		"在0<=A0<MaxInt时，实际转移量为原始金额加一；MaxInt另按机器回绕解释。",
		"在后两步不回绕的假设下，导致发送方余额增加、接收方余额减少。",
		"零金额也可在receiver边界发生回绕并破坏守恒。",
	} {
		f.Reason = text
		for _, failure := range reviewBoundFieldFailures(s, f, "") {
			if strings.HasPrefix(failure.Check, "NATIVE_") {
				t.Fatal("conditional or distinct invariant was rejected", text, failure)
			}
		}
	}
}

func TestV204SourceBoundWitnessesMatchIndependentNativeArithmetic(t *testing.T) {
	s, f := semanticsFixture204(t)
	f.Reason = "原始amount为MaxInt时导致发送方余额增加、接收方余额减少。"
	f.Preconditions = "零金额时sender余额变为-1、receiver变为1，破坏守恒。"
	ws := nativeClaimCounterevidence204(s, f, "")
	if len(ws) != 2 {
		t.Fatal("both actual original fields require counterevidence", ws)
	}
	for _, w := range ws {
		text := f.Reason
		if w.Field == "preconditions" {
			text = f.Preconditions
		}
		if text[w.Start:w.End] != w.Claim || w.TraceSHA != Hash(JSON(s.nativeStages196.Traces[0])) || w.SourceDigest != s.Digest || ValidateEvidence(s, w.Evidence) != nil {
			t.Fatal("witness binding", w)
		}
		switch w.Kind {
		case "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE":
			s0, r0, a1 := int32(math.MaxInt32), int32(0), int32(math.MinInt32)
			s1, r1 := s0-a1, r0+a1
			if s1 != -1 || r1 != math.MinInt32 || s1 >= s0 || r1 >= r0 {
				t.Fatal("not a signed-direction counterexample", s1, r1)
			}
		case "NATIVE_ZERO_SUM_COUNTEREXAMPLE":
			s0, r0, a1 := int32(0), int32(0), int32(1)
			s1, r1 := s0-a1, r0+a1
			if s1 != -1 || r1 != 1 || int64(s1)+int64(r1) != int64(s0)+int64(r0) {
				t.Fatal("zero sum changed", s1, r1)
			}
		default:
			t.Fatal("unexpected kind", w)
		}
	}
}

func TestV204RenamedAmountUsesItsActualSourceSymbol(t *testing.T) {
	source := strings.ReplaceAll(strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1), "amount", "tokens")
	s := transferFixture(t, source)
	a := SourceNativeStages196(s)
	if len(a.Traces) != 1 || a.Traces[0].Symbols["A0"] != "tokens" {
		t.Fatal("renamed source unsupported", a)
	}
	s.nativeStages196, s.claimEvidence203, s.claimSemantics204 = &a, true, true
	f := Finding{Category: "CM-G05", Evidence: a.Traces[0].Stages[0].Evidence, Reason: "实际转移金额为原始 tokens+1。"}
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
		t.Fatal("source symbol was hardcoded")
	}
}

func TestV204ActualDirectionCorrectionRequiresTheOriginalField(t *testing.T) {
	source, f := semanticsFixture204(t)
	f.Reason = "当原始amount为MaxInt时导致发送方余额增加、接收方余额减少。"
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		plan := item["repair_field_plan"].(RepairFieldPlan)
		if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "reason" {
			t.Fatal("must correct original reason", plan)
		}
		fixed := "MaxInt分支按机器回绕计算；S0=MaxInt、R0=0时，S1=-1、R1=MinInt，发送方并不增加。"
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "使用源码允许的MaxInt案例核对机器算术，不推断账本效果。", Patch: &ReviewPatch{Reason: &fixed}}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil || calls != 1 || s.partial || s.r.Quality.Candidates[0].Draft.Reason != f.Reason || s.r.Quality.Candidates[0].Disposition != "revise" {
		t.Fatal(e, calls, s.partial, s.r.Diagnostics)
	}
}

func TestV204NegatedScopeCannotExemptTheFollowingPositiveClaim(t *testing.T) {
	s, f := semanticsFixture204(t)
	for _, tc := range []struct{ text, check string }{
		{"不满足A0<MaxInt，实际转移量为原始金额加一。", "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED"},
		{"并非普通非回绕分支，实际转移量为原始金额加一。", "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED"},
		{"不能在后两步不回绕的假设下，导致发送方余额增加、接收方余额减少。", "NATIVE_SIGNED_DIRECTION_COUNTEREXAMPLE"},
	} {
		f.Reason = tc.text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), tc.check) {
			t.Fatal("a negated qualifier hid a positive assertion", tc)
		}
	}
}
