package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func delegatedDecision(c BusinessCheck) BusinessDecision {
	d := BusinessDecision{ID: c.ID, Disposition: "source_consistent", Basis: "有界源码在同一ticket的非空标记读取后先拒绝重复，再写业务值和标记。", Preconditions: "正常源调用返回，GetState与PutState返回nil并使用一致的选定状态视图；不证明实际提交、回滚或并发安全。", Suggestion: "保留GetState和PutState错误检查及原始业务值，不声称补丁已执行。", EvidenceIDs: []string{c.ID}}
	if c.SourceStatus == "DECLARED_GUARD_MISSING" {
		d.Disposition = "candidate_violation"
		d.Basis = "工具策略要求同一ticket的标记，但源码标记键跟随body或标记值为空，未建立同一标识的非空标记拒绝。"
		d.Suggestion = "将GetState和PutState的seen键绑定ticket并写入非空标记，保留两个PutState和GetState的错误处理；当前补丁未验证。"
	}
	for _, cause := range c.Causes {
		d.CauseIDs = append(d.CauseIDs, cause.ID)
		d.RepairActions = append(d.RepairActions, cause.Repair)
	}
	if c.ReplayConditions != nil {
		d.Preconditions += "第二次GetState返回空字符串。"
	}
	return d
}
func TestDelegatedReplayReviewAndUnifiedEntry(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		src := delegationFixtureSource
		if unsafe {
			src = strings.ReplaceAll(src, `"seen",id`, `"seen",body`)
		}
		dir, s := delegationFixture(t, src)
		checks := checkReplayRequirements(s)
		if checks[0].Delegation == nil {
			t.Fatal(JSON(checks))
		}
		c := checks[0]
		want := "SOURCE_CONSISTENT_REVIEW_REQUIRED"
		if unsafe {
			want = "CANDIDATE_VIOLATION_REVIEW_REQUIRED"
		}
		out, e := applyBusinessReview(s, checks, []BusinessDecision{delegatedDecision(c)}, sdkReference(s))
		if e != nil || out[0].Status != want {
			t.Fatalf("review %v: %v %s", unsafe, e, JSON(out))
		}
		calls := 0
		caller := func(_ context.Context, _ ModelConfig, p string, in, target interface{}) (Usage, error) {
			calls++
			if p == discoveryContract {
				target.(*ModelOutput).Findings = []ModelFinding{}
				return Usage{Requests: 1}, nil
			}
			data := in.(map[string]interface{})
			cs := data["business_checks"].([]BusinessCheck)
			target.(*ReviewOutput).Decisions = []ReviewDecision{}
			target.(*ReviewOutput).BusinessDecisions = []BusinessDecision{delegatedDecision(cs[0])}
			return Usage{Requests: 1}, nil
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "delegated", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
		if e != nil || calls != 2 || r.Quality.Execution != "COMPLETE" || r.Quality.BusinessChecks[0].Status != want || r.Quality.SourceExecuted || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
			t.Fatalf("entry %v: calls=%d err=%v %s", unsafe, calls, e, JSON(r))
		}
	}
}

const delegationFixtureSource = `package p
import(sdk "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InitContract()protogo.Response{return sdk.Success(nil)}
func(c *Contract)UpgradeContract()protogo.Response{return sdk.Success(nil)}
func(c *Contract)InvokeContract(method string)protogo.Response{switch method{case "record":return execute(sdk.Instance.GetArgs());default:return sdk.Error("method")}}
func execute(args map[string][]byte)protogo.Response{return recordTicket(string(args["ticket"]),string(args["body"]))}
func recordTicket(ticket,body string)protogo.Response{id:=ticket;old,err:=sdk.Instance.GetState("seen",id);if err!=nil{return sdk.Error(err.Error())};if old!=""{return sdk.Error("duplicate")};if err:=sdk.Instance.PutState("records",id,body);err!=nil{return sdk.Error(err.Error())};if err:=sdk.Instance.PutState("seen",id,"done");err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(body))}
`

func delegationFixture(t *testing.T, src string) (string, Snapshot) {
	t.Helper()
	dir, _ := qualityFixture(t, src)
	for n, text := range map[string]string{"go.mod": "module delegated\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", "audit-policy.json": `{"replay_protection":{"recordTicket":{"identifier_parameter":"ticket","marker_namespace":"seen"}}}`} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, e := SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return dir, s
}
func TestDelegatedReplaySeparatesIdentifierFromPayload(t *testing.T) {
	for _, readKey := range []string{"id", "body"} {
		for _, writeKey := range []string{"id", "body"} {
			t.Run(readKey+"/"+writeKey, func(t *testing.T) {
				src := strings.Replace(delegationFixtureSource, `GetState("seen",id)`, `GetState("seen",`+readKey+`)`, 1)
				src = strings.Replace(src, `PutState("seen",id,"done")`, `PutState("seen",`+writeKey+`,"done")`, 1)
				_, s := delegationFixture(t, src)
				out := checkReplayRequirements(s)
				want := "DECLARED_GUARD_MISSING"
				if readKey == "id" && writeKey == "id" {
					want = "GUARD_AND_MARKER_PRESENT"
				}
				if len(out) != 1 || out[0].SourceStatus != want || out[0].Delegation == nil || !delegatedReplayCanonical(s, out[0]) {
					t.Fatalf("%s: %s", want, JSON(out))
				}
				if len(out[0].Checks) != 0 {
					t.Fatal("source cause misfiled as validation failure", out[0].Checks)
				}
				if out[0].Delegation.Inputs["ticket"] != "ticket" || out[0].Delegation.Method != "record" {
					t.Fatal(out[0].Delegation)
				}
				if want == "DECLARED_GUARD_MISSING" && (len(out[0].Causes) != 1 || out[0].Causes[0].Code != "REPLAY_IDENTIFIER_KEY_MISMATCH") {
					t.Fatal(out[0].Causes)
				}
			})
		}
	}
}
func TestDelegatedReplayRetainsUnknownOutsideBoundedSubset(t *testing.T) {
	mutations := map[string]string{
		"same_input_keys":        strings.Replace(delegationFixtureSource, `args["body"]`, `args["ticket"]`, 1),
		"discarded_read_error":   strings.Replace(delegationFixtureSource, `if err!=nil{return sdk.Error(err.Error())};`, ``, 1),
		"discarded_write_error":  strings.Replace(delegationFixtureSource, `if err:=sdk.Instance.PutState("records",id,body);err!=nil{return sdk.Error(err.Error())};`, `sdk.Instance.PutState("records",id,body);`, 1),
		"early_write":            strings.Replace(delegationFixtureSource, `id:=ticket;`, `id:=ticket;sdk.Instance.PutState("records",id,body);`, 1),
		"reassigned_alias":       strings.Replace(delegationFixtureSource, `id:=ticket;`, `id:=ticket;id=body;`, 1),
		"reassigned_parameter":   strings.Replace(delegationFixtureSource, `id:=ticket;`, `id:=ticket;ticket=body;`, 1),
		"extra_delegate_effect":  strings.Replace(delegationFixtureSource, `{return recordTicket(`, `{sdk.Instance.PutState("other","k","v");return recordTicket(`, 1),
		"conditional_delegate":   strings.Replace(delegationFixtureSource, `{return recordTicket(`, `{if false{return sdk.Success(nil)};return recordTicket(`, 1),
		"cyclic_delegate":        strings.Replace(delegationFixtureSource, `return recordTicket(string(args["ticket"]),string(args["body"]))`, `return execute(args)`, 1),
		"unbound_delegate":       strings.Replace(delegationFixtureSource, `return recordTicket(string(args["ticket"]),string(args["body"]))`, `return missing(args)`, 1),
		"hidden_sdk_replacement": delegationFixtureSource + `func init(){sdk.Instance=nil}`,
		"package_variable":       delegationFixtureSource + `var cached string`,
		"missing_receiver_type":  strings.Replace(delegationFixtureSource, `type Contract struct{}`, ``, 1),
		"receiver_alias":         strings.Replace(delegationFixtureSource, `type Contract struct{}`, `type Contract = Missing`, 1),
		"extra_route":            strings.Replace(delegationFixtureSource, `default:return`, `case "other":return execute(sdk.Instance.GetArgs());default:return`, 1),
		"mutable_marker":         strings.Replace(delegationFixtureSource, `PutState("seen",id,"done")`, `PutState("seen",id,body)`, 1),
	}
	for name, src := range mutations {
		t.Run(name, func(t *testing.T) {
			_, s := delegationFixture(t, src)
			out := checkReplayRequirements(s)
			if name == "mutable_marker" {
				if len(out) != 1 || out[0].SourceStatus != "DECLARED_GUARD_MISSING" ||
					out[0].Delegation == nil || out[0].Delegation.MarkerInputKey != "body" ||
					len(out[0].Causes) != 1 || out[0].Causes[0].Code != nestedMarkerInputCause ||
					out[0].ReplayConditions != nil || !delegatedReplayCanonical(s, out[0]) {
					t.Fatalf("expected an explicitly bounded marker-input violation: %s", JSON(out))
				}
				return
			}
			if len(out) != 1 || out[0].SourceStatus != "UNSUPPORTED_FLOW" || out[0].Delegation != nil {
				t.Fatalf("unproved source promoted: %s", JSON(out))
			}
		})
	}
}
func TestDelegatedReplayBindsFormalIdentifierToExternalInput(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		src := strings.Replace(delegationFixtureSource, `args["ticket"]`, `args["opaque-ref"]`, 1)
		want := "GUARD_AND_MARKER_PRESENT"
		if unsafe {
			src = strings.ReplaceAll(src, `"seen",id`, `"seen",body`)
			want = "DECLARED_GUARD_MISSING"
		}
		_, s := delegationFixture(t, src)
		cs := checkReplayRequirements(s)
		if len(cs) != 1 || cs[0].Delegation == nil || cs[0].SourceStatus != want || !delegatedReplayCanonical(s, cs[0]) {
			t.Fatal(string(JSON(cs)))
		}
		proof := cs[0].Delegation
		if proof.IdentifierKey != "opaque-ref" || proof.Inputs["ticket"] != "opaque-ref" || proof.Inputs["body"] != "body" {
			t.Fatal(string(JSON(proof)))
		}
	}
}
func TestDelegatedReplayProofRejectsTampering(t *testing.T) {
	_, s := delegationFixture(t, delegationFixtureSource)
	v := checkReplayRequirements(s)[0]
	if v.Delegation == nil {
		t.Fatal(JSON(v))
	}
	for _, name := range []string{"proof_key", "parameter_input", "alias_input", "method", "proof_source", "source_status", "scope", "cause", "missing_proof", "foreign_id"} {
		t.Run(name, func(t *testing.T) {
			c := checkReplayRequirements(s)[0]
			switch name {
			case "proof_key":
				c.Delegation.ReadKey = "forged"
			case "parameter_input":
				c.Delegation.Inputs["ticket"] = "forged"
			case "alias_input":
				c.Delegation.Aliases["id"] = "body"
			case "method":
				c.Delegation.Method = "invented"
			case "proof_source":
				c.Delegation.SourceDigest = "stale"
			case "source_status":
				c.SourceStatus = "DECLARED_GUARD_MISSING"
			case "scope":
				c.Scope = "all contracts safe"
			case "cause":
				c.Causes = []ReplayCause{{Code: "invented"}}
			case "missing_proof":
				c.Delegation = nil
			case "foreign_id":
				c.ID = "b_foreign"
			}
			if delegatedReplayCanonical(s, c) {
				t.Fatal("tampered proof accepted")
			}
			d := BusinessDecision{ID: c.ID, Disposition: "source_consistent", Basis: "source bounded marker keys agree", Preconditions: "normal SDK calls return nil; no real commit evidence", Suggestion: "preserve errors; no tested patch", EvidenceIDs: []string{c.ID}}
			if out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s)); e == nil || out[0].Status != "UNRESOLVED" {
				t.Fatal("forged review accepted", out, e)
			}
		})
	}
}
func TestDelegatedReplaySourcePolicyAndDirectoryPins(t *testing.T) {
	for _, mode := range []string{"source_digest", "source_bytes", "policy", "sdk_version", "same_directory", "different_directory"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := delegationFixture(t, delegationFixtureSource)
			original := checkReplayRequirements(s)[0]
			switch mode {
			case "source_digest":
				s.Digest = "stale"
			case "source_bytes":
				s.Manifest.Files[0].Data = append([]byte(" "), s.Manifest.Files[0].Data...)
			case "policy":
				s.Policy.Replays["recordTicket"] = ReplayRequirement{Identifier: "body", Namespace: "seen"}
			case "sdk_version":
				if e := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module delegated\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.5\n"), 0600); e != nil {
					t.Fatal(e)
				}
				var e error
				s, e = SnapshotDir(dir)
				if e != nil {
					t.Fatal(e)
				}
			case "same_directory", "different_directory":
				parts := strings.SplitN(delegationFixtureSource, "func recordTicket", 2)
				if e := os.WriteFile(filepath.Join(dir, "main.go"), []byte(parts[0]), 0600); e != nil {
					t.Fatal(e)
				}
				root := dir
				if mode == "different_directory" {
					root = filepath.Join(dir, "nested")
					if e := os.Mkdir(root, 0700); e != nil {
						t.Fatal(e)
					}
				}
				target := `package p
import(sdk "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func recordTicket` + parts[1]
				if e := os.WriteFile(filepath.Join(root, "target.go"), []byte(target), 0600); e != nil {
					t.Fatal(e)
				}
				var e error
				s, e = SnapshotDir(dir)
				if e != nil {
					t.Fatal(e)
				}
			}
			if delegatedReplayCanonical(s, original) {
				t.Fatal("stale proof survived changed source or policy")
			}
			cs := checkReplayRequirements(s)
			if mode == "same_directory" {
				if len(cs) != 1 || cs[0].SourceStatus != "GUARD_AND_MARKER_PRESENT" || cs[0].Delegation == nil {
					t.Fatal(string(JSON(cs)))
				}
			} else if len(cs) != 1 || cs[0].SourceStatus != "UNSUPPORTED_FLOW" || cs[0].Delegation != nil {
				t.Fatalf("unbound source promoted: %s", JSON(cs))
			}
		})
	}
}
func TestDelegatedReplayUnifiedProseAndAdviceChecks(t *testing.T) {
	src := strings.Replace(delegationFixtureSource, `PutState("seen",id,"done")`, `PutState("seen",id,"")`, 1)
	for _, tc := range []struct{ name, key, value, precondition, basis, suffix, code string }{
		{name: "alias_constant", key: "id", value: `"done"`},
		{name: "formal_constant", key: "ticket", value: `"done"`},
		{name: "empty_constant", key: "id", value: `""`, code: "REPLAY_MARKER_ADVICE_COUNTEREXAMPLE_EMPTY_MARKER"},
		{name: "empty_payload", key: "id", value: "body", code: "REPLAY_MARKER_ADVICE_COUNTEREXAMPLE_EMPTY_MARKER"},
		{name: "wrong_key", key: "body", value: `"done"`, code: "REPLAY_MARKER_ADVICE_MARKER_TARGET_NOT_BOUND"},
		{name: "invented_key", key: "foreign", value: `"done"`, code: "REPLAY_MARKER_ADVICE_MARKER_TARGET_NOT_BOUND"},
		{name: "contradictory_error", key: "id", value: `"done"`, precondition: "PutState返回错误，随后到达成功返回。", code: "BUSINESS_SUCCESS_SDK_ERROR_CONTRADICTION:preconditions"},
		{name: "invented_panic", key: "id", value: `"done"`, basis: "空标记不能建立非空标记拒绝，缺失参数导致panic。", code: "BUSINESS_ZERO_MAP_LOOKUP_CLAIM_UNSUPPORTED:basis"},
		{name: "reject_original_empty_input", key: "id", value: `"done"`, suffix: "缺失参数直接拒绝。", code: "BUSINESS_ZERO_MAP_LOOKUP_CLAIM_UNSUPPORTED:suggestion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := delegationFixture(t, src)
			caller := func(_ context.Context, _ ModelConfig, p string, in, target interface{}) (Usage, error) {
				if p == discoveryContract {
					target.(*ModelOutput).Findings = []ModelFinding{}
					return Usage{Requests: 1}, nil
				}
				c := in.(map[string]interface{})["business_checks"].([]BusinessCheck)[0]
				d := delegatedDecision(c)
				d.Suggestion = `将原空标记值替换为非空常量：sdk.Instance.PutState("seen",` + tc.key + `,` + tc.value + `)，保留所有GetState和PutState错误处理、输入域及业务返回。` + tc.suffix
				if tc.precondition != "" {
					d.Preconditions = tc.precondition
				}
				if tc.basis != "" {
					d.Basis = tc.basis
				}
				target.(*ReviewOutput).Decisions = []ReviewDecision{}
				target.(*ReviewOutput).BusinessDecisions = []BusinessDecision{d}
				return Usage{Requests: 1}, nil
			}
			r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Project: "delegated-advice", Path: dir, Mode: "audit", Model: qualityTestConfig()}, caller)
			if e != nil || len(r.Quality.BusinessChecks) != 1 {
				t.Fatalf("entry: %v", e)
			}
			c := r.Quality.BusinessChecks[0]
			if tc.code == "" {
				if r.Quality.Execution != "COMPLETE" || c.Status != "CANDIDATE_VIOLATION_REVIEW_REQUIRED" {
					t.Fatalf("valid advice rejected: %s %s", r.Quality.Execution, JSON(c.Checks))
				}
			} else if r.Quality.Execution != "PARTIAL" || c.Status != "UNRESOLVED" || !strings.Contains(string(JSON(c.Checks)), tc.code) {
				t.Fatalf("bad advice accepted or wrong diagnostic: %s %s %s", r.Quality.Execution, c.Status, JSON(c.Checks))
			}
			if r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
				t.Fatal("unsupported execution/approval claim")
			}
		})
	}
}
func TestDelegatedReplayGroupedArgumentsDepthAndEmptyMarker(t *testing.T) {
	bridge := `return recordTicket(string(args["ticket"]),string(args["body"]))`
	for depth := 1; depth <= 4; depth++ {
		t.Run(string(rune('0'+depth)), func(t *testing.T) {
			src := delegationFixtureSource
			if depth > 1 {
				src = strings.Replace(src, bridge, `return one(args)`, 1)
				src += "\n" + `func one(args map[string][]byte)protogo.Response{` + bridge + `}`
			}
			if depth > 2 {
				src = strings.Replace(src, bridge, `return two(args)`, 1)
				src += "\n" + `func two(args map[string][]byte)protogo.Response{` + bridge + `}`
			}
			if depth > 3 {
				src = strings.Replace(src, bridge, `return three(args)`, 1)
				src += "\n" + `func three(args map[string][]byte)protogo.Response{` + bridge + `}`
			}
			_, s := delegationFixture(t, src)
			c := checkReplayRequirements(s)[0]
			if depth <= 3 && c.SourceStatus != "GUARD_AND_MARKER_PRESENT" {
				t.Fatal(JSON(c))
			}
			if depth == 4 && c.SourceStatus != "UNSUPPORTED_FLOW" {
				t.Fatal("depth limit lost", JSON(c))
			}
		})
	}
	_, s := delegationFixture(t, strings.Replace(delegationFixtureSource, `PutState("seen",id,"done")`, `PutState("seen",id,"")`, 1))
	c := checkReplayRequirements(s)[0]
	if c.SourceStatus != "DECLARED_GUARD_MISSING" || len(c.Causes) != 1 || c.Causes[0].Code != "EMPTY_MARKER_WRITE" {
		t.Fatal(JSON(c))
	}
}
func TestDelegatedReplayFrozenAuthoredPair(t *testing.T) {
	root := os.Getenv("AUDIT_DELEGATED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("explicit read-only authored source path absent")
	}
	for _, row := range []struct{ id, status string }{{"95bf1d724f08", "DECLARED_GUARD_MISSING"}, {"87cd11e47707", "GUARD_AND_MARKER_PRESENT"}} {
		s, e := SnapshotDir(filepath.Join(root, row.id))
		if e != nil {
			t.Fatal(e)
		}
		c := checkReplayRequirements(s)[0]
		if c.SourceStatus != row.status || c.Delegation == nil || !delegatedReplayCanonical(s, c) {
			t.Fatal(row.id, string(JSON(c)))
		}
	}
}
