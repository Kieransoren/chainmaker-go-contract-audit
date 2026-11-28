package audit

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func nativeClaimFixture203(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	s, _, f := reportFixture198(t)
	s.claimEvidence203 = true
	f.Reason = "使用自增后机器值，可能不等于原金额。"
	f.Preconditions = "原有解析、SDK读取和全部源码guard通过。"
	return s, f
}

func TestV203NaturalIdentityShorthandIsAnActualFieldObligation(t *testing.T) {
	s, f := identityReferenceFixture201(t)
	s.claimEvidence203 = true
	for _, text := range []string{
		`SDK身份读取成功，但 pk 与 own... 不相等而 org 等于 org。`,
		`SDK身份读取成功；其公钥等于 own... 但组织不等于 org。`,
		`own...指源码配置的完整组织值；其公钥等于 own...。`,
		`own...指源码配置的完整身份值；其公钥等于 own...。`,
		`own...指源码配置的完整公钥；own...指源码配置的完整组织值；其公钥等于 own...。`,
	} {
		f.Preconditions = text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_IDENTITY_PROSE_REFERENCE_UNRESOLVED") {
			t.Fatal("actual natural-language reference ambiguity still admitted", text)
		}
		plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
		if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
			t.Fatal("the original precondition must be corrected", plan)
		}
	}
}

func TestV203ZeroRefutesClaimedPositiveNecessaryCondition(t *testing.T) {
	s, f := nativeClaimFixture203(t)
	f.Preconditions = "触发不一致需 amount>=1（零金额时A1=1也会改变余额）。"
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_POSITIVE_NECESSITY_COUNTEREXAMPLE") {
		t.Fatal("zero counterexample still not checked against actual model precondition")
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	var value map[string]json.RawMessage
	_ = json.Unmarshal(JSON(plan), &value)
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" || len(value["source_native_claim_counterevidence"]) == 0 {
		t.Fatal("missing source-bound actual-field zero counterevidence", string(JSON(plan)))
	}
}

func TestV203UnqualifiedAmountEqualityRequiresBranchOrMachineScope(t *testing.T) {
	s, f := nativeClaimFixture203(t)
	for _, text := range []string{"实际转移量为原始金额+1。", "实际转移量为 A0+1。", "随后使用 A1=amount+1。"} {
		f.Reason = text
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
			t.Fatal("unqualified mathematical interpretation has no MaxInt counterevidence", text)
		}
	}
}

func TestV203SupportedNumericProseAndCriticismRemainAllowed(t *testing.T) {
	s, f := nativeClaimFixture203(t)
	for _, text := range []string{
		"当0<=A0<MaxInt时，实际转移量为 A0+1；A0=MaxInt时A1=MinInt。",
		"使用A1=wrap_w(A0+1)，再分别计算两次余额算术。",
		"实际转移量并非总是A0+1。",
		"“实际转移量为 A0+1”不符合源码，应区分回绕。",
		"零金额也存在不一致，不需要 amount>=1。",
	} {
		f.Reason, f.Preconditions = text, "原有源码guard通过。"
		for _, failure := range reviewBoundFieldFailures(s, f, "") {
			if strings.HasPrefix(failure.Check, "NATIVE_AMOUNT_") {
				t.Fatal("qualified/negated/criticized statement rejected", text, failure)
			}
		}
	}
}

func TestV203IdentityDefinedReferencesAndAttributedExamplesRemainAllowed(t *testing.T) {
	s, f := identityReferenceFixture201(t)
	s.claimEvidence203 = true
	for _, text := range []string{
		"公钥等于源码配置的完整公钥而组织不匹配。",
		"恰有一个身份值匹配声明值（例如 pk 与 own... 不相等）。",
		"选定测试身份：公钥等于 own...，不是源码配置值。",
		"“其公钥等于 own...”不符合源码，应改为完整配置值。",
		"本次输入日志为 own...，与身份条件无关。",
		"own...指源码配置的完整公钥；其公钥等于 own...。",
		"own...指源码配置的完整公钥；pk 等于 own...。",
	} {
		f.Preconditions = text
		if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "SOURCE_IDENTITY_PROSE_REFERENCE_UNRESOLVED") {
			t.Fatal("defined reference/example/criticism became an obligation", text)
		}
	}
}

func TestV203ClaimNegationDoesNotHideALaterPositiveOccurrence(t *testing.T) {
	s, f := nativeClaimFixture203(t)
	f.Reason = "这不是SDK报错，实际转移量为 A0+1。"
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED") {
		t.Fatal("unrelated earlier negation hid the actual positive claim")
	}
}

func TestV203SourceGuardExcludingZeroHasNoZeroCounterexample(t *testing.T) {
	source := strings.Replace(transferTestSource(true, false), "senderBalance-=amount;", "amount++;senderBalance-=amount;", 1)
	source = strings.Replace(source, "if amount<0", "if amount<1", 1)
	s := transferFixture(t, source)
	a := SourceNativeStages196(s)
	if len(a.Traces) != 1 {
		t.Fatal("guard language unexpectedly unsupported", a)
	}
	s.nativeStages196, s.claimEvidence203 = &a, true
	f := Finding{Category: "CM-G05", Evidence: a.Traces[0].Stages[0].Evidence, Preconditions: "触发不一致需 amount>=1。"}
	if len(nativeClaimCounterevidence203(s, f, "")) != 0 {
		t.Fatal("guard-rejected zero became a witness")
	}
}

func TestV203NativeWitnessByteBindingAndIndependentMachineArithmetic(t *testing.T) {
	s, f := nativeClaimFixture203(t)
	f.Reason = "中文前缀：实际转移量为 A0+1。"
	f.Preconditions = "触发不一致需 amount>=1。"
	witnesses := nativeClaimCounterevidence203(s, f, "")
	if len(witnesses) != 2 {
		t.Fatal("missing both independent obligations", witnesses)
	}
	for _, w := range witnesses {
		text := f.Reason
		if w.Field == "preconditions" {
			text = f.Preconditions
		}
		if text[w.Start:w.End] != w.Claim || ValidateEvidence(s, w.Evidence) != nil || w.SourceDigest != s.Digest || w.SDKInterfaceSHA != sdkReference(s).InterfaceSHA || w.TraceSHA != Hash(JSON(s.nativeStages196.Traces[0])) {
			t.Fatal("unbound field/source/SDK/case", w)
		}
		input := w.Case.Input
		if input.Bits != 32 {
			t.Fatal("independent test expects the selected32-bit witness", input)
		}
		a0, _ := strconv.ParseInt(input.Amount, 10, 32)
		sender, _ := strconv.ParseInt(input.Sender, 10, 32)
		receiver, _ := strconv.ParseInt(input.Receiver, 10, 32)
		a1, s1, r1 := int32(a0), int32(sender), int32(receiver)
		a1++
		s1 -= a1
		r1 += a1
		if strconv.FormatInt(int64(a1), 10) != w.Case.A1 || strconv.FormatInt(int64(s1), 10) != w.Case.Sender || strconv.FormatInt(int64(r1), 10) != w.Case.Receiver {
			t.Fatal("typed witness differs from native Go arithmetic", w)
		}
		if w.Kind == "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED" && (a0 != math.MaxInt32 || int64(a1) == a0+1) {
			t.Fatal("not an actual mathematical/machine disagreement", w)
		}
		if w.Kind == "NATIVE_AMOUNT_POSITIVE_NECESSITY_COUNTEREXAMPLE" && (a0 != 0 || a1 != 1) {
			t.Fatal("not a zero discrepancy", w)
		}
	}
}

func TestV203UnboundTamperedAndHistoricalAnalysisRemainUnproved(t *testing.T) {
	for _, kind := range []string{"disabled", "category", "foreign_evidence", "missing_analysis", "tampered_case", "ambiguous_trace", "unknown_sdk"} {
		t.Run(kind, func(t *testing.T) {
			s, f := nativeClaimFixture203(t)
			f.Reason = "实际转移量为 A0+1。"
			switch kind {
			case "disabled":
				s.claimEvidence203 = false
			case "category":
				f.Category = "CM-G04"
			case "foreign_evidence":
				f.Evidence.Quote = "not the bound source"
			case "missing_analysis":
				s.nativeStages196 = nil
			case "tampered_case":
				s.nativeStages196.Traces[0].Cases[0].A1 = "forged"
			case "ambiguous_trace":
				s.nativeStages196.Traces = append(s.nativeStages196.Traces, s.nativeStages196.Traces[0])
			case "unknown_sdk":
				for i := range s.Manifest.Files {
					if s.Manifest.Files[i].Path == "go.mod" {
						s.Manifest.Files[i].Data = []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v0.0.0\n")
						s.Manifest.Files[i].SHA256 = Hash(s.Manifest.Files[i].Data)
					}
				}
			}
			if len(nativeClaimCounterevidence203(s, f, "")) != 0 {
				t.Fatal("unproved source promoted", kind)
			}
		})
	}
}

func TestV203ActualFrozen202FieldsAreNotHiddenByHostDisplay(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires preserved202 reports and exact source")
	}
	for _, tc := range []struct{ block, id, check string }{{"block-01", "630134905682", "SOURCE_IDENTITY_PROSE_REFERENCE_UNRESOLVED"}, {"block-02", "630134905682", "SOURCE_IDENTITY_PROSE_REFERENCE_UNRESOLVED"}, {"block-01", "f93f9d8c6568", "NATIVE_AMOUNT_POSITIVE_NECESSITY_COUNTEREXAMPLE"}, {"block-02", "f93f9d8c6568", "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED"}} {
		t.Run(tc.block+tc.id, func(t *testing.T) {
			raw, e := os.ReadFile(filepath.Join(root, "outputs/quality-v2.0.2-identity", tc.block, "checkpoint/attempt/results.json"))
			if e != nil {
				t.Fatal(e)
			}
			var tape struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if json.Unmarshal(raw, &tape) != nil {
				t.Fatal("invalid original tape")
			}
			manifestBytes, e := os.ReadFile(filepath.Join(root, "outputs/quality-v2.0.2-identity", tc.block, "public-manifest.json"))
			if e != nil {
				t.Fatal(e)
			}
			var manifest []struct {
				ID    string            `json:"case_id"`
				Path  string            `json:"path"`
				Files map[string]string `json:"files"`
			}
			if json.Unmarshal(manifestBytes, &manifest) != nil {
				t.Fatal("invalid original block manifest")
			}
			sourcePath := ""
			for _, item := range manifest {
				if item.ID == tc.id {
					sourcePath = filepath.Join(root, filepath.FromSlash(item.Path))
					for name, hash := range item.Files {
						data, e := os.ReadFile(filepath.Join(sourcePath, filepath.FromSlash(name)))
						if e != nil || Hash(data) != hash {
							t.Fatal("original source fixture pin failed", name, e)
						}
					}
				}
			}
			if sourcePath == "" {
				t.Fatal("source absent from original block manifest")
			}
			found := false
			for _, task := range tape.Tasks {
				if task.ID != tc.id {
					continue
				}
				found = true
				s, e := SnapshotDir(sourcePath)
				if e != nil {
					t.Fatal(e)
				}
				s.claimEvidence203 = true
				a := SourceNativeStages196(s)
				s.nativeStages196 = &a
				r := task.Report
				if r.SourceDigest != s.Digest || r.Quality.Version != "unified-audit-v2.0.2" || len(r.Quality.Candidates) != 1 {
					t.Fatal("not exact original202 source/report")
				}
				c := r.Quality.Candidates[0]
				if !hasExplanationCheck189(reviewBoundFieldFailures(s, c.Draft, c.Basis), tc.check) {
					t.Fatal("actual failed model field bypassed", tc.check)
				}
			}
			if !found {
				t.Fatal("required original case absent")
			}
		})
	}
}

func TestV203ReviewRequiresActualOriginalFieldAndRetainsInitialFailure(t *testing.T) {
	for _, good := range []bool{false, true} {
		t.Run(strconv.FormatBool(good), func(t *testing.T) {
			source, f := nativeClaimFixture203(t)
			f.Preconditions = "触发不一致需 amount>=1。"
			s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				calls++
				item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
				p := item["repair_field_plan"].(RepairFieldPlan)
				if len(p.RequiredPatchFields) != 1 || p.RequiredPatchFields[0] != "preconditions" || len(p.NativeClaimEvidence203) != 1 {
					t.Fatal("missing first-review original-field evidence", p)
				}
				d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "零金额亦可导致金额偏差，保留原有解析和SDK错误检查。"}
				text := "原有guard全部通过；原金额为零时自增机器值为1，仍可能有金额偏差。"
				if good {
					d.Patch = &ReviewPatch{Preconditions: &text}
				} else {
					d.Patch = &ReviewPatch{Suggestion: &text}
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{d}
				return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil || s.partial == good || calls < 1 || calls > 2 || s.r.Quality.Candidates[0].Draft.Preconditions != f.Preconditions {
				t.Fatal(e, s.partial, calls)
			}
		})
	}
}

func TestV203NewReviewerBasisRequiresAnActualBoundedCorrection(t *testing.T) {
	source, f := nativeClaimFixture203(t)
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, prompt string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		basis := "实际转移量为 A0+1。"
		if calls == 2 {
			raw, err := json.Marshal(in)
			trace := s.r.Quality.ReviewRepair
			if err != nil || trace == nil || trace.MessageBytes203 != len(raw)+len(prompt) || trace.MessageBytes203 > 48000 || trace.PrettyMessageBytes203 <= 48000 {
				t.Fatal("repair must count actual compact input while retaining the pretty diagnostic size", err, trace)
			}
			p := item["repair_field_plan"].(RepairFieldPlan)
			if len(p.RequiredPatchFields) != 0 || len(p.NativeClaimEvidence203) != 1 || p.NativeClaimEvidence203[0].Field != "basis" {
				t.Fatal("new basis failure not bound to actual field", p)
			}
			basis = "当0<=A0<MaxInt时，实际转移量为A0+1；A0=MaxInt时A1=MinInt。"
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "accept", Basis: basis}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil || calls != 2 || s.partial || s.r.Quality.ReviewRepair == nil {
		t.Fatal(e, calls, s.partial, string(JSON(s.r.Quality.ReviewRepair)), string(JSON(s.r.Quality.Candidates)), string(JSON(s.r.Diagnostics)))
	}
	found := false
	for _, c := range s.r.Quality.ReviewRepair.InitialCandidates[0].Checks {
		found = found || c == "NATIVE_AMOUNT_EQUALITY_SCOPE_UNSPECIFIED"
	}
	if !found {
		t.Fatal("initial bad basis erased")
	}
}

func TestV203SnapshotEnablesCurrentPolicyAndExact202Switch(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(strconv.FormatBool(legacy), func(t *testing.T) {
			dir, _ := qualityFixture(t, transferTestSource(true, false))
			if e := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"), 0600); e != nil {
				t.Fatal(e)
			}
			s := &unifiedSession{q: Request{Path: dir, LegacyClaimEvidenceForEvaluation: legacy}, r: Report{Quality: &QualityReport{}}}
			if e := snapshotStage(context.Background(), s); e != nil || s.source.claimEvidence203 == legacy {
				t.Fatal(e, legacy, s.source.claimEvidence203)
			}
		})
	}
}
