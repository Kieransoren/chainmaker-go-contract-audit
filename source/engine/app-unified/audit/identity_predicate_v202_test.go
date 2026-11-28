package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const identityExpandedCheck202 = "SOURCE_IDENTITY_EXPANDED_REFERENCE_MISMATCH"
const identityUnboundCheck202 = "SOURCE_IDENTITY_REFERENCE_UNRESOLVED"

func expandedIdentityFixture202(t *testing.T) (Snapshot, Finding) {
	t.Helper()
	s, f := identityReferenceFixture201(t)
	f.Preconditions = `调用 record 的已认证 SDK 身份满足 pk != "own..." 且 org == "org"，或 pk == "own..." 且 org != "org"；身份读取无错误。`
	return s, f
}

func TestV202ActualExpandedXORRequiresThePreconditionField(t *testing.T) {
	s, f := expandedIdentityFixture202(t)
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityExpandedCheck202) {
		t.Fatal("expanded XOR still bypasses source-reference validation")
	}
	p := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(p.RequiredPatchFields) != 1 || p.RequiredPatchFields[0] != "preconditions" {
		t.Fatal("neighbor suggestion cannot repair the actual failed field", p)
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(JSON(p), &data) != nil || len(data["source_identity_predicate_counterexamples"]) == 0 {
		t.Fatal("new source-bound conditional witness absent", string(JSON(p)))
	}
}

func TestV202ExpandedIdentityControls(t *testing.T) {
	s, f := expandedIdentityFixture202(t)
	for _, tc := range []struct {
		Name, Text string
		Bad        bool
	}{
		{"original201_shape", f.Preconditions, true},
		{"full_references", strings.ReplaceAll(f.Preconditions, `"own..."`, `"owner"`), false},
		{"parentheses", `(pk!="own..." && org=="org") || (pk=="own..." && org!="org")`, true},
		{"reordered", `(org!="org" 且 pk=="own...") 或 (org=="org" 且 pk!="own...")`, true},
		{"changed_org", `pk!="owner" 且 org=="other"，或 pk=="owner" 且 org!="other"`, true},
		{"chosen_attacker", `选定测试身份：(pk!="own..." && org=="org") || (pk=="own..." && org!="org")`, false},
		{"criticism", `“(pk!="own..." && org=="org") || (pk=="own..." && org!="org")”不符合源码配置，需改正。`, false},
		{"criticized_then_later_asserted", `“(pk!="own..." && org=="org") || (pk=="own..." && org!="org")”不符合源码；实际仍满足 (pk!="own..." && org=="org") || (pk=="own..." && org!="org")。`, true},
		{"not_xor", `pk!="own..." && org=="org" && pk=="own..." && org!="org"`, false},
		{"unknown_connector", `pk!="own..." 之后 org=="org" 或 pk=="own..." 之后 org!="org"`, false},
		{"rebound_unsupported", `pk!="own..." && org=="org" || pk=="different" && org!="org"`, false},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			f.Preconditions = tc.Text
			if got := hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityExpandedCheck202); got != tc.Bad {
				t.Fatal(tc.Text, got, tc.Bad)
			}
		})
	}
}

func TestV202UnquotedShorthandIsUnresolvedRatherThanAConcreteWitness(t *testing.T) {
	s, f := expandedIdentityFixture202(t)
	f.Preconditions = `调用 record；pk 不匹配但 org==org，或 org 不匹配但 pk==own...（恰好一个条件不满足）；SDK读取成功。`
	failures := reviewBoundFieldFailures(s, f, "")
	if !hasExplanationCheck189(failures, identityUnboundCheck202) || hasExplanationCheck189(failures, identityExpandedCheck202) {
		t.Fatal("ambiguous shorthand was accepted or mislabeled as a concrete proof", failures)
	}
	f.Preconditions = `调用 record；SDK读取成功；pk 或 org 恰好一项不匹配源码中的完整配置值。`
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityUnboundCheck202) {
		t.Fatal("unambiguous source-reference prose was rejected")
	}
}

func TestV202FirstReviewCannotFixOnlyNeighborSuggestion(t *testing.T) {
	for _, good := range []bool{false, true} {
		t.Run(map[bool]string{false: "neighbor_only", true: "actual_preconditions"}[good], func(t *testing.T) {
			source, f := expandedIdentityFixture202(t)
			s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
				calls++
				item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
				p, ok := item["repair_field_plan"].(RepairFieldPlan)
				if !ok || len(p.RequiredPatchFields) != 1 || p.RequiredPatchFields[0] != "preconditions" {
					t.Fatal("first review missed actual field", item)
				}
				d := ReviewDecision{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "仅按当前源码引用核对，保留SDK错误检查及写前拒绝。"}
				if good {
					v := strings.ReplaceAll(f.Preconditions, `"own..."`, `"owner"`)
					d.Patch = &ReviewPatch{Preconditions: &v}
				} else {
					v := f.Suggestion
					d.Patch = &ReviewPatch{Suggestion: &v}
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{d}
				return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
			}
			err := reviewStage(context.Background(), s)
			if err != nil || s.partial == good || calls < 1 || calls > 2 || s.r.Quality.Candidates[0].Draft.Preconditions != f.Preconditions {
				t.Fatal(err, good, s.partial, calls)
			}
		})
	}
}

func TestV202ConcreteWitnessHasIndependentTruthAndUTF8ByteBindings(t *testing.T) {
	body := `pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};org,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if pk!="owner" && org!="组织且甲"{return fmt.Errorf("no")};return nil`
	_, s, f := identityAdviceFixture200(t, body)
	f.Suggestion = "保留完整源码引用及SDK错误处理。"
	f.Preconditions = `前提 (pk!="owner" 且 org=="组织或乙") 或 (pk=="owner" 且 org!="组织或乙")；另有 pk=="owner" 的后续文字。`
	p := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	var shape struct {
		Witnesses []struct {
			Field    string            `json:"field"`
			Start    int               `json:"claim_start_byte"`
			End      int               `json:"claim_end_byte"`
			Claim    string            `json:"claimed_reference_characterization"`
			Evidence Evidence          `json:"guard_evidence"`
			Values   map[string]string `json:"conditional_sdk_identity_values"`
			Source   bool              `json:"source_predicate_matches"`
			Stated   bool              `json:"stated_predicate_matches"`
		} `json:"source_identity_predicate_counterexamples"`
	}
	if json.Unmarshal(JSON(p), &shape) != nil || len(shape.Witnesses) != 1 {
		t.Fatal("UTF8 connector characters inside literals were changed or other clause hid the claim", string(JSON(p)))
	}
	w := shape.Witnesses[0]
	pk, org := w.Values["pk"], w.Values["org"]
	independentSource := (pk != "owner" && org == "组织且甲") || (pk == "owner" && org != "组织且甲")
	independentStated := (pk != "owner" && org == "组织或乙") || (pk == "owner" && org != "组织或乙")
	if w.Field != "preconditions" || f.Preconditions[w.Start:w.End] != w.Claim || ValidateEvidence(s, w.Evidence) != nil || w.Source != independentSource || w.Stated != independentStated || w.Source == w.Stated {
		t.Fatal("source/byte proof or actual counterexample is wrong", w)
	}
}

func TestV202PrivateLegacyAndAuthorityRemainOutsideNewProof(t *testing.T) {
	for _, mode := range []string{"legacy201", "legacy200", "explicit_policy", "category", "unrelated_evidence"} {
		t.Run(mode, func(t *testing.T) {
			s, f := expandedIdentityFixture202(t)
			switch mode {
			case "legacy201":
				s.legacyIdentityPredicates202 = true
			case "legacy200":
				s.legacyIdentityReferences201 = true
			case "explicit_policy":
				s.Policy.Callers = map[string]CallerRequirement{"record": {PublicKey: "different", Organization: "org", Match: "all"}}
			case "category":
				f.Category = "CM-G04"
			case "unrelated_evidence":
				fn := decisionFunctions(s)["record"][0]
				f.Evidence = fn.unit.evidence(fn.decl)
			}
			if w, u := identityReferenceAnalysis202(s, f, ""); len(w) != 0 || len(u) != 0 {
				t.Fatal("unbound authority/evidence or original policy changed", mode, w, u)
			}
			if mode == "legacy201" {
				var data map[string]json.RawMessage
				_ = json.Unmarshal(JSON(buildRepairFieldPlan(s, CandidateRecord{Draft: f})), &data)
				if len(data["source_identity_predicate_counterexamples"]) != 0 || len(data["source_identity_unresolved_references"]) != 0 {
					t.Fatal("legacy201 payload changed", data)
				}
			}
		})
	}
}

func TestV202ReviewerBasisCannotBypassNewPredicateChecks(t *testing.T) {
	source, f := expandedIdentityFixture202(t)
	bad := f.Preconditions
	f.Preconditions = strings.ReplaceAll(bad, `"own..."`, `"owner"`)
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, _ string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		basis := bad
		if calls == 2 {
			basis = "保留源码的完整公钥/组织引用，实际错误检查及写前拒绝；不推断外部策略。"
		}
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "accept", Basis: basis}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if err := reviewStage(context.Background(), s); err != nil || calls != 2 || s.partial || s.r.Quality.ReviewRepair == nil {
		t.Fatal(err, calls, s.partial, s.r.Quality.ReviewRepair)
	}
	found := false
	for _, check := range s.r.Quality.ReviewRepair.InitialCandidates[0].Checks {
		found = found || check == identityExpandedCheck202
	}
	if !found {
		t.Fatal("failed first reviewer basis was not retained")
	}
}

func TestV202ActualFrozen201ReportsExposeExpandedAndUnresolvedFields(t *testing.T) {
	root := os.Getenv("AUDIT_PROJECT_ROOT")
	if root == "" {
		t.Skip("requires preserved201 reports and their pinned source")
	}
	sourcePath := filepath.Join(root, "comparison-data/contracts/630134905682")
	snapshot, err := SnapshotDir(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{"block-01", "block-02"} {
		t.Run(block, func(t *testing.T) {
			path := filepath.Join(root, "outputs/quality-v2.0.1-identity", block, "checkpoint/attempt/results.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var tape struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if json.Unmarshal(raw, &tape) != nil {
				t.Fatal("not a preserved201 report file")
			}
			found := false
			for _, task := range tape.Tasks {
				if task.ID != "630134905682" {
					continue
				}
				found = true
				r := task.Report
				if r.SourceDigest != snapshot.Digest || r.Quality == nil || r.Quality.Version != "unified-audit-v2.0.1" || len(r.Quality.Candidates) != 1 {
					t.Fatal("not the exact original201 source/report")
				}
				f := r.Quality.Candidates[0].Draft
				w, u := identityReferenceAnalysis202(snapshot, f, "")
				if block == "block-01" {
					if len(w) != 1 || len(u) != 0 || w[0].SourceValues["pk"] != strings.Repeat("a", 64) || w[0].StatedValues["pk"] != "aaaa..." || w[0].SourceMatches == w[0].StatedMatches {
						t.Fatal("actual expanded201 condition still not detected", w, u)
					}
				} else if len(w) != 0 || len(u) != 1 || u[0].Claim != "pk==aaaa..." {
					t.Fatal("actual shorthand was not kept unresolved", w, u)
				}
			}
			if !found {
				t.Fatal("identity task absent")
			}
		})
	}
}

func TestV202UnresolvedReferenceControls(t *testing.T) {
	s, f := expandedIdentityFixture202(t)
	for _, text := range []string{`“pk==own...”不符合源码；应保留原配置值。`, `选定测试身份 pk==own...，并不代表源码配置值。`, `调用时 pk 等于源码配置的完整公钥且SDK读取成功。`, `obj.pk==own...属于其他对象，未建立当前变量绑定。`} {
		f.Preconditions = text
		if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityUnboundCheck202) {
			t.Fatal("attribution/example/other object became an identity reference obligation", text)
		}
	}
}
