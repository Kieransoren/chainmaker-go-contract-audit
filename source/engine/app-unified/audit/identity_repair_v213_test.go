package audit

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func correctionSession213(t *testing.T, s Snapshot, f Finding) (*unifiedSession, []CandidateRecord, ReviewOutput, []CandidateRecord) {
	t.Helper()
	original := []CandidateRecord{{ID: "one", Original: f, Draft: f}}
	first := ReviewOutput{Decisions: []ReviewDecision{{ID: "one", Disposition: "accept", Basis: "保留源码风险，保留SDK错误检查，不声称源码或补丁已执行。"}}}
	checked, e := applyReview(s, original, first, sdkReference(s))
	if e != nil || len(checked) != 1 || checked[0].Disposition != "unresolved" {
		t.Fatal("controlled first failure missing", e, checked)
	}
	u := Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}
	session := &unifiedSession{source: s, q: Request{Model: qualityTestConfig()}, store: Store{Root: t.TempDir()}, r: Report{AIStatus: "OK", Usage: u, Quality: &QualityReport{SDK: sdkReference(s), Semantics: "UNREVIEWED", FixVerification: "NOT_TESTED", Calls: []QualityCall{{Stage: "candidate_review", Usage: u, RawOutput: string(JSON(first))}}}}}
	return session, original, first, checked
}

func TestV213LiteralCorrectionRunsThroughUnifiedEntry(t *testing.T) {
	s, f := literalSnapshot213(t, literalSource213())
	dir := t.TempDir()
	for _, file := range s.Manifest.Files {
		if e := AtomicWrite(filepath.Join(dir, file.Path), file.Data); e != nil {
			t.Fatal(e)
		}
	}
	calls := 0
	good := "将allowed中的||改为&&，保留原完整身份常量、SDK身份读取错误和写入错误检查。"
	caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		if p == discoveryContract {
			out.(*ModelOutput).Findings = []ModelFinding{{Category: "CM-G06", Evidence: f.Evidence, Reason: "源码逻辑或仅匹配一个身份即放行，违反全部匹配策略。", Preconditions: "两个SDK身份读取无错，仅匹配一项，PutState成功。", Suggestion: `将allowed改为key=="7777...7777" && organization=="settlement.example.org"。`}}
		} else {
			for _, item := range in.(map[string]interface{})["candidates"].([]map[string]interface{}) {
				d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "accept", Basis: "组合逻辑不符合当前策略，保留现有SDK错误处理。"}
				if strings.Contains(p, reviewRepairContract) {
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Suggestion: &good}
				}
				out.(*ReviewOutput).Decisions = append(out.(*ReviewOutput).Decisions, d)
			}
		}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "identity-literal-unified", Mode: "audit", Model: qualityTestConfig()}, caller)
	if e != nil || calls != 3 || r.Quality.Execution != "COMPLETE" || r.Quality.ReviewRepair == nil || r.Quality.ReviewRepair.CallsAdded != 1 || len(r.Findings) != 1 || r.Findings[0].Suggestion != good || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Quality.SourceExecuted {
		t.Fatal("unified correction did not preserve source/approval/accounting boundary", e, calls, r.Quality)
	}
}

func TestV213IdentityLiteralFailureUsesOneBoundedFieldCorrection(t *testing.T) {
	s, f := literalSnapshot213(t, literalSource213())
	f.Reason = "声明要求两项身份同时满足，源码逻辑或允许只匹配一项。"
	f.Preconditions = "两个SDK身份读取均无错误，恰好一项匹配，PutState成功。"
	f.Suggestion = `将allowed改为key=="7777...7777" && organization=="settlement.example.org"，保留SDK错误检查。`
	session, original, first, checked := correctionSession213(t, s, f)
	before := string(JSON(checked))
	calls := 0
	good := "将allowed中的||改为&&，保留源码完整公钥和组织值、SDK身份读取错误以及commit写入错误检查；身份拒绝发生在写入之前。"
	session.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		text := string(JSON(in))
		if !strings.Contains(p, reviewRepairContract) || !strings.Contains(text, "IDENTITY_ADVICE_BOUND_LITERAL_CHANGED") || !strings.Contains(text, "host_identity_literal_changes") {
			t.Fatal("identity field feedback/witness absent", text)
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "one", Disposition: "revise", Basis: "只修正建议并保留源码/策略完整身份值，未声称补丁测试通过。", Patch: &ReviewPatch{Suggestion: &good}}}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	updated, e := session.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || len(updated[0].Checks) != 0 || updated[0].Proposal == nil || patchFinding(updated[0].Draft, updated[0].Proposal.Patch).Suggestion != good || updated[0].Draft.Suggestion != f.Suggestion || string(JSON(checked)) != before {
		t.Fatal("identity correction not bounded/source-preserving", e, calls, updated)
	}
	if session.r.Quality.ReviewRepair == nil || session.r.Quality.ReviewRepair.Status != "PASSED_HOST_CHECKS_REVIEW_REQUIRED" || session.r.Quality.Semantics != "UNREVIEWED" || session.r.Quality.FixVerification != "NOT_TESTED" {
		t.Fatal("repair or approval boundary lost")
	}
	session.repairReview(context.Background(), original, first, checked, nil)
	if calls != 1 {
		t.Fatal("correction repeated")
	}
}

func TestV213ExistingSDKEffectFailureCanReachBoundedCorrection(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("journal","record",raw);value,e:=sdk.Instance.GetState("journal","record");if e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}
`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("journal","record",raw)`, "CM-G04")
	f.Reason = "PutState返回错误所以没有应用状态，后续GetState成功时仍可能返回成功。"
	f.Preconditions = "PutState返回非nil错误，随后GetState返回nil错误。"
	f.Suggestion = "检查PutState返回的错误并在非nil时返回sdk.Error，保留后续GetState错误检查与读取失败返回。"
	session, original, first, checked := correctionSession213(t, s, f)
	calls := 0
	good := "SDK返回错误不能单独确定写入是否已应用；本源码继续GetState，且只有其无错时返回Success，因而忽略了SDK写入错误。"
	session.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		text := string(JSON(in))
		if !strings.Contains(text, "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN") || !strings.Contains(text, "host_sdk_error_effect_counterexamples") {
			t.Fatal("SDK effect field feedback/witness absent")
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: "one", Disposition: "revise", Basis: "区分SDK错误与状态应用，未推断提交或回滚。", Patch: &ReviewPatch{Reason: &good}}}
		return Usage{Requests: 1, InputTokens: 10, OutputTokens: 10, CostKnownUSD: true}, nil
	}
	updated, e := session.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || calls != 1 || len(updated[0].Checks) != 0 || updated[0].Proposal == nil || patchFinding(updated[0].Draft, updated[0].Proposal.Patch).Reason != good || updated[0].Draft.Reason != f.Reason {
		t.Fatal("SDK check did not reach one bounded correction", e, calls, updated)
	}
}

func TestV213LegacySDKRepairRoutingKeepsOriginalPartialWithoutRequest(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("journal","record",raw);return sdk.Success([]byte(raw))}
`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	s.legacySDKRepairRouting213 = true
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("journal","record",raw)`, "CM-G04")
	f.Reason = "PutState返回错误所以没有应用状态。"
	f.Preconditions = "PutState返回非nil错误。"
	f.Suggestion = "检查PutState返回错误，错误时返回sdk.Error并拒绝。"
	session, original, first, checked := correctionSession213(t, s, f)
	before := string(JSON(checked))
	session.caller = func(context.Context, ModelConfig, string, interface{}, interface{}) (Usage, error) {
		t.Fatal("old212 SDK-only failure sent a new request")
		return Usage{}, nil
	}
	updated, e := session.repairReview(context.Background(), original, first, checked, nil)
	if e != nil || string(JSON(updated)) != before || session.r.Quality.ReviewRepair != nil || len(buildRepairFieldPlan(s, checked[0]).SDKErrorEffects211) != 0 {
		t.Fatal("original212 correction routing changed", e, updated)
	}
}
