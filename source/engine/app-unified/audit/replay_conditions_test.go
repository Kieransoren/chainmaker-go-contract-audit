package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayConditionRecordedProseThroughFormalRun(t *testing.T) {
	corpus := os.Getenv("AUDIT_DELEGATED_SOURCE_FIXTURES")
	tapes := os.Getenv("AUDIT_REPLAY_CONDITION_RECORDED_STUDY")
	if corpus == "" || tapes == "" {
		t.Skip("explicit parsed-source and recorded-prose paths required")
	}
	for _, tc := range []struct {
		block, id                    string
		corrected, blocked, repaired bool
	}{
		{"block-01", "95bf1d724f08", false, false, false},
		{"block-02", "95bf1d724f08", false, true, false},
		{"block-01", "87cd11e47707", false, false, false},
		{"block-02", "87cd11e47707", false, false, false},
		{"block-02", "95bf1d724f08", true, false, false},
		{"block-02", "95bf1d724f08", false, false, true},
	} {
		name := tc.block + "/" + tc.id
		if tc.corrected {
			name += "/source-corrected-control"
		}
		if tc.repaired {
			name += "/scripted-field-correction-control"
		}
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(tapes, tc.block, "checkpoint", "attempt", "results.json"))
			if err != nil {
				t.Fatal(err)
			}
			var tape struct {
				Tasks []struct {
					ID     string `json:"case_id"`
					Report Report `json:"report"`
				} `json:"tasks"`
			}
			if err = json.Unmarshal(raw, &tape); err != nil {
				t.Fatal(err)
			}
			var original BusinessDecision
			for _, task := range tape.Tasks {
				if task.ID == tc.id && task.Report.Quality != nil && len(task.Report.Quality.BusinessChecks) == 1 && task.Report.Quality.BusinessChecks[0].Proposal != nil {
					original = *task.Report.Quality.BusinessChecks[0].Proposal
				}
			}
			if original.ID == "" {
				t.Fatal("recorded proposal absent")
			}
			if tc.corrected {
				original.Basis = "标记读写使用body而非ticket；在相同ticket、不同body且第二次标记读取为空时，重复拒绝可被绕过。原有读取和两次写入的错误均被检查。"
				original.Preconditions += "第二次GetState返回空字符串。"
			}
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, _ string, input, output interface{}) (Usage, error) {
				calls++
				switch out := output.(type) {
				case *ModelOutput:
					out.Findings = []ModelFinding{}
				case *ReviewOutput:
					c := input.(map[string]interface{})["business_checks"].([]BusinessCheck)[0]
					d := original
					// This is recorded-prose compatibility under the new source
					// version, not a new model result. Bind new host IDs explicitly.
					d.ID, d.EvidenceIDs = c.ID, []string{c.ID}
					d.CauseIDs, d.RepairActions = nil, nil
					for _, cause := range c.Causes {
						d.CauseIDs = append(d.CauseIDs, cause.ID)
						d.RepairActions = append(d.RepairActions, cause.Repair)
					}
					out.Decisions = []ReviewDecision{}
					out.BusinessDecisions = []BusinessDecision{d}
				case *BusinessFieldRepairOutput229:
					data := input.(map[string]interface{})
					var plan BusinessFieldRepairPlan229
					if err := json.Unmarshal(JSON(data["business_field_repair_plan229"]), &plan); err != nil {
						t.Fatal(err)
					}
					out.SourceDigest = plan.SourceDigest
					out.PlanDigest = data["business_field_repair_plan_sha256229"].(string)
					for _, item := range plan.Items {
						ids := item.CopyExactIdentifiers
						correction := BusinessFieldCorrection229{CheckID: item.CheckID, OriginalDecisionDigest: item.OriginalDecisionDigest, Disposition: "unresolved", EvidenceIDs: ids.EvidenceIDs, CauseIDs: ids.CauseIDs, RepairActions: ids.RepairActions, Edits: []BusinessFieldEdit229{}}
						if tc.repaired {
							correction.Disposition = item.SourceSupportedDisposition
							for _, target := range item.Targets {
								replacement := ""
								switch target.Field {
								case "basis":
									replacement = "标记键跟随body而非ticket；相同ticket改变body且第二次GetState返回空字符串时可绕过重复拒绝。读写错误均已检查。"
								case "preconditions":
									replacement = "正常调用、SDK读取与两次写入均返回nil错误且视图一致；同一ticket配不同body再次进入，第二次GetState返回空字符串；未验证部署、并发、链上提交或回滚。"
								default:
									t.Fatal("unplanned correction field", target.Field)
								}
								correction.Edits = append(correction.Edits, BusinessFieldEdit229{Field: target.Field, OriginalTextDigest: target.OriginalTextDigest, Replacement: replacement})
							}
						}
						out.Corrections = append(out.Corrections, correction)
					}
				default:
					t.Fatalf("unexpected fake callback type %T", output)
				}
				return Usage{Requests: 1, CostKnownUSD: tc.repaired}, nil
			}
			r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: tc.id, Path: filepath.Join(corpus, tc.id), Mode: "audit", Model: qualityTestConfig()}, caller)
			if err != nil || r.Quality == nil || len(r.Quality.BusinessChecks) != 1 {
				t.Fatal("formal Run", err)
			}
			c := r.Quality.BusinessChecks[0]
			if tc.blocked {
				if r.Quality.Execution != "PARTIAL" || c.Status != "UNRESOLVED" || !strings.Contains(string(JSON(c.Checks)), "BUSINESS_REPLAY_SECOND_READ_EMPTY_CONDITION_UNSPECIFIED") {
					t.Fatalf("missing necessary condition passed: %s %s %s", r.Quality.Execution, c.Status, JSON(c.Checks))
				}
			} else if r.Quality.Execution != "COMPLETE" || len(c.Checks) != 0 {
				t.Fatalf("supported recorded/corrected prose rejected: %s %s", r.Quality.Execution, JSON(c.Checks))
			}
			if tc.repaired {
				trace := r.Quality.BusinessRepair227
				if calls != 3 || trace == nil || trace.Status != "SELECTED_PASSED_HOST_CHECKS_REVIEW_REQUIRED" || trace.CallsAdded != 1 || len(trace.InitialChecks) != 1 || trace.InitialChecks[0].Status != "UNRESOLVED" || len(trace.InitialChecks[0].QualityClaims227) != 2 || trace.FieldRepair229 == nil || len(trace.FieldRepair229.Changes) != 2 || c.Proposal.Suggestion != original.Suggestion {
					t.Fatalf("bounded correction lost failure or modified unplanned advice: calls=%d %s", calls, JSON(trace))
				}
				for _, w := range trace.InitialChecks[0].QualityClaims227 {
					if w.ReplayCountermodel == nil || w.ReplayCountermodel.Calls[2].Outcome != "REJECT_DUPLICATE" {
						t.Fatal("countermodel not bound to correction feedback")
					}
				}
			}
			if calls < 2 || calls > 3 || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("scope or callback accounting changed", calls)
			}
		})
	}
}

func TestReplayConditionAbstractCountermodelsAcrossKeyRoles(t *testing.T) {
	for _, read := range []string{"id", "body"} {
		for _, write := range []string{"id", "body"} {
			t.Run(read+"/"+write, func(t *testing.T) {
				src := strings.Replace(delegationFixtureSource, `GetState("seen",id)`, `GetState("seen",`+read+`)`, 1)
				src = strings.Replace(src, `PutState("seen",id,"done")`, `PutState("seen",`+write+`,"done")`, 1)
				_, s := delegationFixture(t, src)
				c := checkReplayRequirements(s)[0]
				if read == "id" && write == "id" {
					if c.ReplayConditions != nil {
						t.Fatal("safe key alignment received a replay countermodel")
					}
					return
				}
				facts := c.ReplayConditions
				if facts == nil || facts.ProofID != c.Delegation.ID || facts.SourceDigest != s.Digest || facts.SDKSHA != sdkReference(s).InterfaceSHA || !delegatedReplayCanonical(s, c) {
					t.Fatal("unbound facts", string(JSON(c)))
				}
				positive, negative := facts.Possible.Calls, facts.Countermodel.Calls
				if len(positive) != 2 || len(negative) != 3 || positive[0].ReadValue != "" || positive[1].ReadValue != "" || positive[1].Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
					t.Fatal("invalid conditional replay witness")
				}
				if positive[0].Identifier != positive[1].Identifier || positive[0].Inputs[facts.PayloadKey] == positive[1].Inputs[facts.PayloadKey] {
					t.Fatal("witness is not the same identifier with changed payload")
				}
				if negative[0].Identifier != negative[2].Identifier || negative[1].Identifier == negative[2].Identifier || negative[2].Outcome != "REJECT_DUPLICATE" || negative[2].ReadValue != "done" || negative[1].WriteKey != negative[2].ReadKey {
					t.Fatal("countermodel does not refute changed-payload-implies-empty", string(JSON(facts.Countermodel)))
				}
				// A marker source proof uses two separate namespaces; no business
				// write was invoked here or inferred to be durably committed.
				if !strings.Contains(facts.Scope, "No target execution") {
					t.Fatal("scope missing")
				}
			})
		}
	}
}

func TestReplayConditionRecognizedNecessaryPremisesAndNegativeControls(t *testing.T) {
	src := strings.ReplaceAll(delegationFixtureSource, `"seen",id`, `"seen",body`)
	_, s := delegationFixture(t, src)
	c := checkReplayRequirements(s)[0]
	for _, text := range []string{
		`SDK读写为nil且视图一致；第二次GetState返回空字符串。`,
		`同一ticket更换body，第二次seen/body2为空。`,
		`第二次old==""，且所有SDK操作返回nil。`,
		`第二次 GetState("seen",body2)==""。`,
		`For the second call, old is empty.`,
		`old==""，且SDK调用无错。`,
	} {
		if !replayEmptyAttemptCondition(c, text) {
			t.Errorf("explicit condition rejected: %s", text)
		}
	}
	for _, text := range []string{
		`SDK读写返回nil且视图一致；同一ticket更换body。`,
		`第一次GetState返回空字符串；第二次body发生改变。`,
		`首次old==""，之后重复调用。`,
		`第二次old不为空。`,
		`第二次old为空或非空均可。`,
		`第二次old为空，或其他条件成立。`,
		`不要求第二次GetState返回空字符串。`,
		`不要声称第二次old为空。`,
		`原前提“第二次old为空”不成立。`,
		`第二次unrelated==""。`,
		`第二次GetState("foreign",body2)==""。`,
		`先令old=""，随后同一ticket更换body。`,
	} {
		if replayEmptyAttemptCondition(c, text) {
			t.Errorf("missing/negated/foreign condition accepted: %s", text)
		}
	}
}

func TestReplayConditionRenamedBindingsAndProofTampering(t *testing.T) {
	src := strings.ReplaceAll(delegationFixtureSource, `"seen",id`, `"seen",body`)
	src = strings.ReplaceAll(src, "ticket", "receipt")
	src = strings.ReplaceAll(src, "body", "content")
	src = strings.ReplaceAll(src, `"seen"`, `"marks-v1"`)
	src = strings.ReplaceAll(src, "old,", "prior,")
	src = strings.ReplaceAll(src, `old!=`, `prior!=`)
	src = strings.ReplaceAll(src, `args["receipt"]`, `args["opaque-ref"]`)
	dir, _ := delegationFixture(t, src)
	policy := `{"replay_protection":{"recordTicket":{"identifier_parameter":"receipt","marker_namespace":"marks-v1"}}}`
	if err := os.WriteFile(filepath.Join(dir, "audit-policy.json"), []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := checkReplayRequirements(s)[0]
	if c.ReplayConditions == nil || c.ReplayConditions.ReadSymbol != "prior" || c.ReplayConditions.IdentifierKey != "opaque-ref" || c.ReplayConditions.PayloadKey != "content" || !replayEmptyAttemptCondition(c, `第二次marks-v1/content2为空。`) || !replayEmptyAttemptCondition(c, `第二次prior==""。`) {
		t.Fatal("source-specific names or external keys not bound", string(JSON(c)))
	}
	for _, name := range []string{"source", "proof", "SDK", "read-value", "input", "fact-id"} {
		t.Run(name, func(t *testing.T) {
			var changed BusinessCheck
			if err := json.Unmarshal(JSON(c), &changed); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "source":
				changed.ReplayConditions.SourceDigest = "foreign"
			case "proof":
				changed.ReplayConditions.ProofID = "foreign"
			case "SDK":
				changed.ReplayConditions.SDKSHA = "foreign"
			case "read-value":
				changed.ReplayConditions.Countermodel.Calls[2].ReadValue = ""
			case "input":
				changed.ReplayConditions.Possible.Calls[1].Inputs["opaque-ref"] = "different-identifier"
			case "fact-id":
				changed.ReplayConditions.ID = "foreign"
			}
			if delegatedReplayCanonical(s, changed) {
				t.Fatal("tampered transition facts accepted")
			}
			out, err := applyBusinessReview(s, []BusinessCheck{changed}, []BusinessDecision{delegatedDecision(changed)}, sdkReference(s))
			if err == nil || len(out) != 1 || out[0].Status != "UNRESOLVED" {
				t.Fatal("tampered facts promoted a decision")
			}
		})
	}
}
