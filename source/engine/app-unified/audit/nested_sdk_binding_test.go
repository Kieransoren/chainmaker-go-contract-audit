package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nestedFixtureSource() string {
	s := strings.Replace(delegationFixtureSource, `sdk.Instance.GetState("seen",id)`, `readMarker(id)`, 1)
	s = strings.Replace(s, `sdk.Instance.PutState("records",id,body)`, `storeBody(id,body)`, 1)
	s = strings.Replace(s, `sdk.Instance.PutState("seen",id,"done")`, `markSeen(id)`, 1)
	return s + `
func readMarker(key string)(string,error){return sdk.Instance.GetState("seen",key)}
func storeKV(namespace,key,value string)error{return sdk.Instance.PutState(namespace,key,value)}
func markSeen(key string)error{return storeKV("seen",key,"1")}
func storeBody(ticket,body string)error{return storeKV("records",ticket,body)}
`
}

func TestNestedSDKFrozenDevelopmentCohort(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("archived SDK replay requires AUDIT_NESTED_SOURCE_FIXTURES")
	}
	rows := []struct {
		id                    string
		wrong, discard, guard bool
	}{
		{"7522a6425ac0", true, false, false}, {"0ae7bb687c58", false, false, false},
		{"4b03b0f6ab1b", false, true, true}, {"28f26a5baf8b", false, false, true},
	}
	for _, row := range rows {
		t.Run(row.id, func(t *testing.T) {
			s, e := SnapshotDir(filepath.Join(root, row.id))
			if e != nil {
				t.Fatal(e)
			}
			cs := checkReplayRequirements(s)
			if len(cs) != 1 || cs[0].Delegation == nil || cs[0].ToolVersion != nestedReplayVersion {
				t.Fatalf("missing nested binding: %s", JSON(cs))
			}
			c := cs[0]
			p := c.Delegation
			want := "GUARD_AND_MARKER_PRESENT"
			if row.wrong {
				want = "DECLARED_GUARD_MISSING"
			}
			if c.SourceStatus != want || !delegatedReplayCanonical(s, c) || !boundReplayCheckVersion226(s, c) {
				t.Fatal(string(JSON(c)))
			}
			if (p.EmptyIdentifierGuard != nil) != row.guard || len(p.Operations) != 3 {
				t.Fatal(string(JSON(p)))
			}
			key := "ticket"
			if row.wrong {
				key = "body"
			}
			if p.ReadKey != key || p.WriteKey != key || p.IdentifierKey != "ticket" {
				t.Fatal("wrong input binding")
			}
			flow := "PROPAGATED"
			if row.discard {
				flow = "DISCARDED_THEN_NIL"
			}
			if p.Operations[1].ErrorFlow != flow || p.Operations[0].ErrorFlow != "PROPAGATED" || p.Operations[2].ErrorFlow != "PROPAGATED" {
				t.Fatal("wrong error propagation", string(JSON(p)))
			}
			findings := nestedSDKErrorFindings(s, cs)
			if row.discard {
				if len(findings) != 1 || findings[0].Category != "CM-G04" || findings[0].Function != "storeBody" || !strings.Contains(findings[0].Evidence.Quote, "_ =") {
					t.Fatal("missing independent state error", string(JSON(findings)))
				}
			} else if len(findings) != 0 {
				t.Fatal("false state error")
			}
			for _, ev := range p.Evidence {
				if e := ValidateEvidence(s, ev); e != nil {
					t.Fatal(e)
				}
			}
			for _, op := range p.Operations {
				for _, ev := range append(op.Evidence, op.SDKCall, op.Call) {
					if e := ValidateEvidence(s, ev); e != nil {
						t.Fatal(e)
					}
				}
			}
			if row.wrong && (c.ReplayConditions == nil || c.ReplayConditions.Countermodel == nil) {
				t.Fatal("missing repeated-read condition")
			}
			if row.guard {
				model := replayAttemptModel(p, nil, []map[string]string{{"ticket": "", "body": "x"}})
				if len(model) != 1 || model[0].Outcome != "REJECT_EMPTY_IDENTIFIER_BEFORE_STATE_READ" {
					t.Fatal("lost guard", model)
				}
			}
			// Empty payload remains accepted for a fresh nonempty ticket in this model.
			model := replayAttemptModel(p, nil, []map[string]string{{"ticket": "id-a", "body": ""}})
			if len(model) != 1 || model[0].Outcome != "SOURCE_SUCCESS_UNDER_ASSUMPTIONS" {
				t.Fatal("invented payload restriction", model)
			}
			t.Logf("source=%s status=%s operations=%s", s.Digest, c.SourceStatus, JSON(p.Operations))
		})
	}
}

func TestNestedSDKUnifiedEntryRetainsIndependentRisk(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("archived SDK replay requires AUDIT_NESTED_SOURCE_FIXTURES")
	}
	for _, id := range []string{"7522a6425ac0", "0ae7bb687c58", "4b03b0f6ab1b", "28f26a5baf8b"} {
		t.Run(id, func(t *testing.T) {
			path := filepath.Join(root, id)
			calls := 0
			caller := func(_ context.Context, _ ModelConfig, p string, in, target interface{}) (Usage, error) {
				calls++
				wire, err := json.Marshal(in)
				if err != nil || len(wire)+len(p) > 48000 {
					t.Fatalf("input rejected by actual client cap: %d bytes err=%v", len(wire)+len(p), err)
				}
				if err := validateModelInput210(wire); err != nil {
					t.Fatal("live input schema", err)
				}
				t.Logf("request %d serialized_context_bytes=%d", calls, len(wire)+len(p))
				data := in.(map[string]interface{})
				if data["nested_sdk_error_and_input_obligations"] != nestedSDKObligations {
					t.Fatal("model context lost operation contract")
				}
				if discovery, ok := target.(*ModelOutput); ok {
					discovery.Findings = []ModelFinding{}
					return Usage{Requests: 1}, nil
				}
				review, ok := target.(*ReviewOutput)
				var request struct {
					BusinessChecks []BusinessCheck `json:"business_checks"`
				}
				if err := json.Unmarshal(wire, &request); !ok || err != nil || len(request.BusinessChecks) != 1 {
					t.Fatalf("invalid serialized review request: %T, error=%v", target, err)
				}
				review.BusinessDecisions = []BusinessDecision{delegatedDecision(request.BusinessChecks[0])}
				// Deliberately omit risk decisions: the independent CM-G04 must remain
				// visible and unresolved even if the model returns no findings.
				review.Decisions = []ReviewDecision{}
				return Usage{Requests: 1}, nil
			}
			store := Store{Root: t.TempDir()}
			r, e := runUnified(context.Background(), store, Request{Project: "nested", Path: path, Mode: "audit", Model: qualityTestConfig()}, caller)
			if e != nil || calls < 2 || r.Gate != "REVIEW_REQUIRED" || r.Quality.SourceExecuted || r.Quality.FixVerification != "NOT_TESTED" {
				t.Fatalf("entry: %v %s", e, JSON(r))
			}
			if len(r.Quality.BusinessChecks) != 1 || r.Quality.BusinessChecks[0].Delegation == nil {
				t.Fatal("binding lost in report")
			}
			if id == "4b03b0f6ab1b" {
				found := false
				for _, c := range r.Quality.Candidates {
					if c.Draft.Category == "CM-G04" {
						found = true
					}
				}
				if !found || r.Quality.Execution != "PARTIAL" {
					t.Fatalf("omitted review concealed risk: %s", JSON(r))
				}
			} else if r.Quality.Execution != "COMPLETE" {
				t.Fatalf("unexpected unresolved: %s", JSON(r))
			}
			loaded, _, e := store.Load(r.ID)
			if e != nil || Hash(JSON(loaded.Quality.BusinessChecks)) != Hash(JSON(r.Quality.BusinessChecks)) {
				t.Fatal("store binding", e)
			}
		})
	}
}

func TestNestedSDKRejectsUnsupportedBindingsAndReportsMarkerError(t *testing.T) {
	source := nestedFixtureSource()
	rows := []struct{ name, old, new string }{
		{"recursive", `return storeKV("seen",key,"1")`, `return markSeen(key)`},
		{"wrong_guard", `if err:=markSeen(id);err!=nil`, `if err:=markSeen(id);err==nil`},
		{"discarded_marker", `return storeKV("seen",key,"1")`, `_ = storeKV("seen",key,"1");return nil`},
		{"shadowed_function", `id:=ticket;`, `id:=ticket;readMarker:=other;`},
		{"extra_effect", `return storeKV("records",ticket,body)`, `sdk.Instance.PutState("extra",ticket,body);return storeKV("records",ticket,body)`},
		{"wrong_signature", `func storeKV(namespace,key,value string)error`, `func storeKV(namespace,key,value string)string`},
		{"unknown_namespace", `return storeKV("seen",key,"1")`, `return storeKV(key,key,"1")`},
		{"sdk_reassigned", `id:=ticket;`, `id:=ticket;sdk.Instance=nil;`},
		{"response_not_bound", `func execute(args map[string][]byte)protogo.Response`, `func execute(args map[string][]byte)OtherResponse`},
		{"guard_after_read", `old,err:=readMarker(id);`, `old,err:=readMarker(id);if id==""{return sdk.Error("empty")};`},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if !strings.Contains(source, row.old) {
				t.Fatal("bad mutation")
			}
			_, s := delegationFixture(t, strings.Replace(source, row.old, row.new, 1))
			c := checkReplayRequirements(s)[0]
			if row.name == "discarded_marker" {
				if c.SourceStatus != "DECLARED_GUARD_MISSING" || c.ToolVersion != nestedReplayVersion ||
					c.Delegation == nil || len(c.Delegation.Operations) != 3 || len(c.Causes) != 1 {
					t.Fatal("missing bounded marker evidence", string(JSON(c)))
				}
				marker := c.Delegation.Operations[2]
				cause := c.Causes[0]
				if marker.Discard == nil || marker.ErrorFlow != "DISCARDED_THEN_NIL" ||
					cause.Code != nestedMarkerErrorCause || cause.Evidence == nil || *cause.Evidence != *marker.Discard ||
					c.Delegation.Operations[1].ErrorFlow != "PROPAGATED" || !delegatedReplayCanonical(s, c) {
					t.Fatal("marker write error not proven on the correct operation", string(JSON(c)))
				}
				return
			}
			if c.SourceStatus != "UNSUPPORTED_FLOW" || c.Delegation != nil {
				t.Fatal("unsafe proof", string(JSON(c)))
			}
		})
	}
	for _, variant := range []string{"different_directory", "duplicate_name", "different_package"} {
		t.Run(variant, func(t *testing.T) {
			dir, _ := delegationFixture(t, source)
			if variant == "duplicate_name" {
				if e := os.WriteFile(filepath.Join(dir, "extra.go"), []byte(`package p;func storeKV(a,b,c string)error{return nil}`), 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				leaf := `func storeKV(namespace,key,value string)error{return sdk.Instance.PutState(namespace,key,value)}`
				main := strings.Replace(source, leaf, "", 1)
				matches, _ := filepath.Glob(filepath.Join(dir, "*.go"))
				if len(matches) != 1 {
					t.Fatal(matches)
				}
				if e := os.WriteFile(matches[0], []byte(main), 0600); e != nil {
					t.Fatal(e)
				}
				target := dir
				pkg := "p"
				if variant == "different_directory" {
					target = filepath.Join(dir, "other")
				} else {
					pkg = "other"
				}
				if e := os.MkdirAll(target, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(target, "leaf.go"), []byte("package "+pkg+`;import "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";`+leaf), 0600); e != nil {
					t.Fatal(e)
				}
			}
			s, e := SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			c := checkReplayRequirements(s)[0]
			if c.Delegation != nil {
				t.Fatal("cross-unit false binding", string(JSON(c)))
			}
		})
	}
}

func TestNestedSDKCanonicalTamperAndReview(t *testing.T) {
	_, s := delegationFixture(t, nestedFixtureSource())
	cs := checkReplayRequirements(s)
	if len(cs) != 1 || cs[0].Delegation == nil {
		t.Fatal("binding missing")
	}
	c := cs[0]
	for _, mode := range []string{"argument", "flow", "evidence", "guard", "version", "proof_removed", "source", "policy"} {
		t.Run(mode, func(t *testing.T) {
			var got BusinessCheck
			if e := json.Unmarshal(JSON(c), &got); e != nil {
				t.Fatal(e)
			}
			snapshot := s
			switch mode {
			case "argument":
				got.Delegation.Operations[1].Arguments[1].Value = "body"
			case "flow":
				got.Delegation.Operations[1].ErrorFlow = "DISCARDED_THEN_NIL"
			case "evidence":
				got.Delegation.Operations[1].SDKCall.Quote = "forged"
			case "guard":
				got.Delegation.EmptyIdentifierGuard = got.Evidence
			case "version":
				got.ToolVersion = replayDelegationVersion
			case "proof_removed":
				got.Delegation = nil
			case "source":
				snapshot.Digest = "stale"
			case "policy":
				got.Requirement.Identifier = "body"
			}
			if delegatedReplayCanonical(snapshot, got) {
				t.Fatal("tampered proof accepted")
			}
		})
	}
	out, e := applyBusinessReview(s, cs, []BusinessDecision{delegatedDecision(c)}, sdkReference(s))
	if e != nil || out[0].Status != "SOURCE_CONSISTENT_REVIEW_REQUIRED" {
		t.Fatalf("review %v %s", e, JSON(out))
	}
}

func TestNestedSDKExplanationAndAdviceContradictions(t *testing.T) {
	root := os.Getenv("AUDIT_NESTED_SOURCE_FIXTURES")
	if root == "" {
		t.Skip("archived SDK replay requires AUDIT_NESTED_SOURCE_FIXTURES")
	}
	for _, id := range []string{"4b03b0f6ab1b", "28f26a5baf8b"} {
		t.Run(id, func(t *testing.T) {
			s, e := SnapshotDir(filepath.Join(root, id))
			if e != nil {
				t.Fatal(e)
			}
			s.businessQuality227 = true
			c := checkReplayRequirements(s)[0]
			for _, row := range []struct {
				text    string
				blocked bool
			}{
				{"所有SDK错误均已检查。", id == "4b03b0f6ab1b"},
				{"并非所有SDK错误均已检查。", false},
				{"不是并非所有SDK错误均已检查。", id == "4b03b0f6ab1b"},
				{"body为空时必须拒绝。", true},
				{"不应声称body为空时必须拒绝。", false},
				{"不是不应声称body为空时必须拒绝。", true},
				{"保留原空ticket拒绝及空body接受；在辅助函数中返回PutState错误，调用者保留错误检查。", false},
			} {
				t.Run(row.text, func(t *testing.T) {
					d := delegatedDecision(c)
					d.Suggestion = row.text
					w, _ := nestedSDKQualityChecks(s, c, d)
					if (len(w) > 0) != row.blocked {
						t.Fatal("contradiction control", row.text, string(JSON(w)))
					}
					if row.blocked {
						out, e := applyBusinessReview(s, []BusinessCheck{c}, []BusinessDecision{d}, sdkReference(s))
						if e == nil || out[0].Status != "UNRESOLVED" {
							t.Fatal("formal review accepted bad advice", string(JSON(out)))
						}
					}
				})
			}
		})
	}
}
