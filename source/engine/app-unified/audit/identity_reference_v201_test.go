package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const identityReferenceCheck201 = "SOURCE_IDENTITY_EXACTLY_ONE_REFERENCE_MISMATCH"

func identityReferenceFixture201(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	_, s, f := identityAdviceFixture200(t, "")
	f.Suggestion = strings.ReplaceAll(f.Suggestion, `"own..."`, `"owner"`)
	f.Preconditions = `SDK身份读取成功；调用者满足 pk=="own..." 或 org=="org" 中至少一个，但不同时满足两者。`
	return s, f
}

func TestV201PreconditionsReferenceTheActualSourceIdentity(t *testing.T) {
	s, f := identityReferenceFixture201(t)
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityReferenceCheck201) {
		t.Fatal("correct advice hid a still-wrong identity precondition")
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
		t.Fatal("wrong field was selected", plan)
	}
	f.Preconditions = strings.ReplaceAll(f.Preconditions, `"own..."`, `"owner"`)
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityReferenceCheck201) {
		t.Fatal("source-matching XOR was rejected")
	}
}

func TestV201ReferenceControlsKeepChosenAttackInputsAndUnknownsSeparate(t *testing.T) {
	s, f := identityReferenceFixture201(t)
	for _, tc := range []struct {
		Name, Text string
		Bad        bool
	}{
		{"actual200_round2", `发送方满足 pk=="own..." 或 org=="org" 之一（而非两者同时满足），且SDK身份读取无错误。`, true},
		{"wrong_organization", `pk=="owner" 或 org=="other.org" 中至少一个，但不同时满足两者。`, true},
		{"two_changed_references", `pk=="other-key" 或 org=="other.org" 中恰好一项匹配。`, true},
		{"literal_spacing", `pk == "own..." || org == "org" 中至少一个，但不同时满足两者。`, true},
		{"exact_source_values", `pk=="owner" 或 org=="org" 之一（而非两者同时满足）。`, false},
		{"concrete_attacker_conjunction", `具体攻击者输入 pk=="attacker" && org=="org"，只有组织匹配。`, false},
		{"selected_example_not_reference_characterization", `选定测试身份：pk=="attacker" 或 org=="org" 中至少一个，但不同时满足两者。`, false},
		{"single_identity_value", `仅pk=="attacker"时尝试调用。`, false},
		{"no_exactly_one_claim", `输入 pk=="attacker" 或 org=="org"。`, false},
		{"quoted_criticism", `“pk=="own..." 或 org=="org" 中至少一个，但不同时满足两者”不符合源码；应引用完整配置值。`, false},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			f.Preconditions = tc.Text
			got := hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityReferenceCheck201)
			if got != tc.Bad {
				t.Fatal(tc.Text, got, tc.Bad)
			}
		})
	}
}

func TestV201ExactlyOneReferenceCounterexampleAndBooleanFactsEnterSamePlan(t *testing.T) {
	s, f := identityReferenceFixture201(t)
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	var shape struct {
		References []struct {
			Field            string `json:"field"`
			SourceDigest     string `json:"source_digest"`
			SourceExactlyOne bool   `json:"source_exactly_one"`
			StatedExactlyOne bool   `json:"stated_exactly_one"`
		} `json:"source_identity_reference_counterexamples"`
		Boolean *struct {
			Cases []struct {
				Left  bool `json:"inequality_or_rejects"`
				Right bool `json:"negated_matching_and_rejects"`
			} `json:"cases"`
			Scope string `json:"scope"`
		} `json:"source_identity_boolean_equivalence"`
	}
	if json.Unmarshal(JSON(plan), &shape) != nil || len(shape.References) != 1 || shape.References[0].Field != "preconditions" || shape.References[0].SourceDigest != s.Digest || shape.References[0].SourceExactlyOne == shape.References[0].StatedExactlyOne {
		t.Fatal("actual source classification counterexample absent", string(JSON(plan)))
	}
	if shape.Boolean == nil || len(shape.Boolean.Cases) != 4 || !strings.Contains(shape.Boolean.Scope, "all/any") {
		t.Fatal("missing scoped equivalence facts", string(JSON(plan)))
	}
	for _, row := range shape.Boolean.Cases {
		if row.Left != row.Right {
			t.Fatal("DeMorgan identities disagree", row)
		}
	}
}

func TestV201UnifiedReviewMustFixPreconditionsAndPreserveInitialRawText(t *testing.T) {
	source, f := identityReferenceFixture201(t)
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		plan, ok := item["repair_field_plan"].(RepairFieldPlan)
		if !ok || len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "preconditions" {
			t.Fatal("precondition correction not required", item)
		}
		pre := strings.ReplaceAll(f.Preconditions, `"own..."`, `"owner"`)
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "引用原配置公钥和组织，两个完整匹配比较的不匹配OR与匹配AND取反等价；不把原bug允许的单匹配解释成声明合法身份。", Patch: &ReviewPatch{Preconditions: &pre}}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil || calls != 1 || s.partial || len(s.r.Quality.Candidates) != 1 {
		t.Fatal(e, calls, s.partial, s.r.Quality)
	}
	if s.r.Quality.Candidates[0].Draft.Preconditions != f.Preconditions || s.r.Quality.Candidates[0].Proposal.Patch.Preconditions == nil {
		t.Fatal("original/patch lost")
	}
}

func TestV201ReferenceProofHasBoundedAuthorityAndLegacyScope(t *testing.T) {
	for _, mode := range []string{"original200", "old_identity_policy", "explicit_caller_policy", "unrelated_category", "unrelated_evidence"} {
		t.Run(mode, func(t *testing.T) {
			s, f := identityReferenceFixture201(t)
			switch mode {
			case "original200":
				s.legacyIdentityReferences201 = true
			case "old_identity_policy":
				s.legacyIdentityAdvice200 = true
			case "explicit_caller_policy":
				s.Policy.Callers = map[string]CallerRequirement{"record": {PublicKey: "other-configured-key", Organization: "org", Match: "all"}}
			case "unrelated_category":
				f.Category = "CM-G04"
			case "unrelated_evidence":
				fn := decisionFunctions(s)["record"][0]
				f.Evidence = fn.unit.evidence(fn.decl)
			}
			if len(identityReferenceWitnesses201(s, f, "")) != 0 {
				t.Fatal("legacy/explicit authority or unrelated evidence became a source-reference proof", mode)
			}
			if mode == "original200" && buildRepairFieldPlan(s, CandidateRecord{Draft: f}).IdentityBoolean != nil {
				t.Fatal("original200 request context changed")
			}
		})
	}
}

func TestV201UTF8SourceReferencesKeepByteBinding(t *testing.T) {
	body := `pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};org,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if pk!="owner" && org!="组织甲"{return fmt.Errorf("no")};return nil`
	_, s, f := identityAdviceFixture200(t, body)
	f.Suggestion = "保留完整身份和SDK错误处理。"
	f.Preconditions = `身份读取成功，pk=="owner" 或 org=="组织乙" 中恰好一项匹配。`
	witnesses := identityReferenceWitnesses201(s, f, "")
	if len(witnesses) != 1 || witnesses[0].Claim != f.Preconditions[witnesses[0].Start:witnesses[0].End] || witnesses[0].SourceValues["org"] != "组织甲" || witnesses[0].StatedValues["org"] != "组织乙" {
		t.Fatal("UTF8 byte/reference binding failed", witnesses)
	}
}

func TestV201BoundedRepairRevalidatesTheFailedPrecondition(t *testing.T) {
	for _, correct := range []bool{false, true} {
		t.Run(map[bool]string{false: "wrong_neighbor_field", true: "actual_precondition_field"}[correct], func(t *testing.T) {
			source, f := identityReferenceFixture201(t)
			s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
				calls++
				items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
				d := ReviewDecision{ID: items[0]["candidate_id"].(string), Disposition: "accept", Basis: "按原声明复核，SDK错误处理保留。"}
				if calls == 2 {
					d.Disposition = "revise"
					if correct {
						pre := strings.ReplaceAll(f.Preconditions, `"own..."`, `"owner"`)
						d.Patch = &ReviewPatch{Preconditions: &pre}
					} else {
						advice := f.Suggestion
						d.Patch = &ReviewPatch{Suggestion: &advice}
					}
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{d}
				return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil || calls != 2 || s.partial == correct || s.r.Quality.ReviewRepair == nil || s.r.Quality.Candidates[0].Draft.Preconditions != f.Preconditions {
				t.Fatal(e, calls, correct, s.partial, s.r.Quality)
			}
		})
	}
}
