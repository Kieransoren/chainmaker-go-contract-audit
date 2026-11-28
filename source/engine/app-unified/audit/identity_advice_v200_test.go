package audit

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const identityAdviceCheck200 = "ADVICE_REJECTS_SOURCE_ALLOWED_IDENTITY"

func identityAdviceFixture200(t *testing.T, body string) (string, Snapshot, Finding) {
	t.Helper()
	dir, s := callerFixture(t, "&&", "all", "v2.3.4", body)
	if e := os.WriteFile(filepath.Join(dir, "audit-policy.json"), []byte(`{"protected_methods":{"record":"authorize"}}`), 0600); e != nil {
		t.Fatal(e)
	}
	var e error
	s, e = SnapshotDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	fn := decisionFunctions(s)["authorize"][0]
	f := Finding{Category: "CM-G06", Evidence: fn.unit.evidence(fn.decl), Reason: "成功读取SDK身份后，原拒绝条件只在两个身份都不符时触发。", Preconditions: "身份读取成功，公钥或组织仅有一项符合源码声明。", Suggestion: `将authorize条件改为 if pk!="own..." || org!="org" {return fmt.Errorf("forbidden")}；保留SDK身份读取错误返回并在写入前拒绝。`}
	return dir, s, f
}

func TestV200IdentityAdviceCounterexampleAndRequiredField(t *testing.T) {
	_, s, f := identityAdviceFixture200(t, "")
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("abbreviated executable predicate was silently accepted")
	}
	plan := buildRepairFieldPlan(s, CandidateRecord{Draft: f})
	if len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "suggestion" {
		t.Fatal("actual failed advice field not required", plan)
	}
	if len(plan.IdentityWitnesses) != 1 || plan.IdentityWitnesses[0].SourceDigest != s.Digest || plan.IdentityWitnesses[0].Values["pk"] != "owner" || ValidateEvidence(s, plan.IdentityWitnesses[0].Evidence) != nil || plan.IdentityWitnesses[0].SDKInterfaceSHA != sdkReference(s).InterfaceSHA {
		t.Fatal("counterexample not source/SDK/field bound", plan)
	}
	good := strings.ReplaceAll(f.Suggestion, `"own..."`, `"owner"`)
	f.Suggestion = good
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("source identity was rejected")
	}
	badBasis := `建议将authorize改为 if pk!="own..." || org!="org" {return fmt.Errorf("forbidden")}`
	got := reviewBoundFieldFailures(s, f, badBasis)
	if !hasExplanationCheck189(got, identityAdviceCheck200) || got[len(got)-1].Field != "basis" {
		t.Fatal("reviewer approval bypassed advice check", got)
	}
}

func TestV200IdentityAdvicePredicateAndOccurrenceControls(t *testing.T) {
	_, s, f := identityAdviceFixture200(t, "")
	for _, tc := range []struct {
		Name, Text string
		Bad        bool
	}{
		{"full_or", `改为 if pk!="owner" || org!="org" {return fmt.Errorf("denied")}`, false},
		{"wrong_key", `改为 if pk!="different" || org!="org" {return fmt.Errorf("denied")}`, true},
		{"wrong_org", `改为 if pk!="owner" || org!="other.org" {return fmt.Errorf("denied")}`, true},
		{"reversed_equality", `改为 if pk=="owner" && org=="org" {return fmt.Errorf("denied")}`, true},
		{"literal_on_left", `改为 if "own..."!=pk || org!="org" {return fmt.Errorf("denied")}`, true},
		{"extra_deny_preserves_owner", `补充 if pk=="banned" {return fmt.Errorf("denied")}`, false},
		{"unknown_method", `改为 if normalize(pk)!="owner" {return fmt.Errorf("denied")}`, false},
		{"not_error_return", `改为 if pk!="own..." {return nil}`, false},
		{"comment_only", `仅保留注释 // if pk!="wrong" {return fmt.Errorf("denied")}`, false},
		{"block_comment_only", `仅保留注释 /* if pk!="wrong" {return fmt.Errorf("denied")} */`, false},
		{"whole_program_rebinding_unknown", "建议完整改为：\n```go\nfunc authorize() error {pk:=\"own...\";if pk!=\"own...\" {return fmt.Errorf(\"denied\")};return nil}\n```", false},
		{"negative_example", `不要改为 if pk!="own..." || org!="org" {return fmt.Errorf("denied")}`, false},
		{"quoted_criticism", `“if pk!="own..." || org!="org" {return fmt.Errorf("denied")}”不符合源码；应保留完整公钥。`, false},
		{"source_quote", `原代码：if pk!="wrong" || org!="org" {return fmt.Errorf("denied")}；请对照源码。`, false},
		{"negative_then_positive", `不要改为 if pk!="own..." || org!="org" {return fmt.Errorf("denied")}。建议改为 if pk!="another" || org!="org" {return fmt.Errorf("denied")}`, true},
		{"fenced", "建议改为：\n```go\nif pk!=\"own...\" || org!=\"org\" {return fmt.Errorf(\"denied\")}\n```", true},
		{"string_with_braces", `改为 if pk!="own..." || org!="org" {return fmt.Errorf("{not a block}")}`, true},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			f.Suggestion = tc.Text
			got := hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200)
			if got != tc.Bad {
				t.Fatal(tc.Text, got, tc.Bad)
			}
		})
	}
}

func TestV200BadFirstReviewGetsOnlyOneRevalidatedRepair(t *testing.T) {
	for _, correct := range []bool{false, true} {
		t.Run(map[bool]string{false: "bad_second_reply", true: "corrected_second_reply"}[correct], func(t *testing.T) {
			_, source, f := identityAdviceFixture200(t, "")
			s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
			calls := 0
			s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
				calls++
				items := in.(map[string]interface{})["candidates"].([]map[string]interface{})
				d := ReviewDecision{ID: items[0]["candidate_id"].(string), Disposition: "accept", Basis: "仅修复拒绝条件，保留源码中的身份读取错误返回和写入前拒绝。"}
				if calls == 2 && correct {
					advice := strings.ReplaceAll(f.Suggestion, `"own..."`, `"owner"`)
					d.Disposition = "revise"
					d.Patch = &ReviewPatch{Suggestion: &advice}
				}
				out.(*ReviewOutput).Decisions = []ReviewDecision{d}
				return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
			}
			if e := reviewStage(context.Background(), s); e != nil || calls != 2 || s.partial == correct || s.r.Quality.ReviewRepair == nil {
				t.Fatal(e, calls, correct, s.partial, s.r.Quality)
			}
			trace := s.r.Quality.ReviewRepair
			if len(trace.InitialOutput.Decisions) != 1 || trace.InitialOutput.Decisions[0].Disposition != "accept" || len(trace.InitialCandidates[0].Checks) == 0 || s.r.Quality.Candidates[0].Draft.Suggestion != f.Suggestion {
				t.Fatal("first bad acceptance/original text lost", trace)
			}
		})
	}
}

func TestV200IdentityAdviceBindingAndDiversity(t *testing.T) {
	for _, body := range []string{
		`sender,e:=cm.Instance.GetSenderPk();if e!=nil{return e};company,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if sender!="owner" && company!="org"{return fmt.Errorf("no")};return nil`,
		`sender,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if sender!="owner"{return fmt.Errorf("no")};return nil`,
	} {
		_, s, f := identityAdviceFixture200(t, body)
		f.Suggestion = `改为 if sender!="wrong" {return fmt.Errorf("denied")}`
		if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
			t.Fatal("renamed or single identity not bound", body)
		}
	}
	for _, body := range []string{
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};if pk!="owner"{return fmt.Errorf("no")};if pk=="banned"{return fmt.Errorf("no")};return nil`,
		`pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};return helper()`,
	} {
		_, s, f := identityAdviceFixture200(t, body)
		if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
			t.Fatal("ambiguous/unknown source became proof", body)
		}
	}
	_, s, f := identityAdviceFixture200(t, "")
	s.legacyIdentityAdvice200 = true
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) || len(identityAdviceWitnesses200(s, f, "")) != 0 {
		t.Fatal("original199 policy changed")
	}
	_, s, f = identityAdviceFixture200(t, "")
	s.legacyReviewBounds = true
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("legacy policy changed")
	}
	_, s, f = identityAdviceFixture200(t, "")
	f.Category = "CM-G04"
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("unrelated category bound")
	}
	_, s, f = identityAdviceFixture200(t, "")
	fn := decisionFunctions(s)["record"][0]
	f.Evidence = fn.unit.evidence(fn.decl)
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("unrelated function bound")
	}
}

func TestV200FullLengthIdentityAndUnknownSourceControls(t *testing.T) {
	full := strings.Repeat("a", 64)
	body := `pk,e:=cm.Instance.GetSenderPk();if e!=nil{return e};org,e:=cm.Instance.GetSenderOrgId();if e!=nil{return e};if pk!="` + full + `" && org!="revenue.org"{return fmt.Errorf("no")};return nil`
	_, s, f := identityAdviceFixture200(t, body)
	f.Suggestion = `将authorize中的条件改为 ||：if pk!="aaaa..." || org!="revenue.org" {return fmt.Errorf("forbidden")}，保留身份读取错误返回和写入前拒绝。`
	if !hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("actual64-character identity failure missing")
	}
	f.Suggestion = strings.ReplaceAll(f.Suggestion, `"aaaa..."`, strconv.Quote(full))
	if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
		t.Fatal("full source key rejected")
	}
	for _, change := range []string{"unsupported_version", "replaced_sdk", "duplicate_guard", "shadowed_sdk"} {
		t.Run(change, func(t *testing.T) {
			dir, s, f := identityAdviceFixture200(t, "")
			switch change {
			case "unsupported_version":
				os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.3\n"), 0600)
			case "replaced_sdk":
				os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ../custom\n"), 0600)
			case "duplicate_guard":
				p := filepath.Join(dir, "main.go")
				raw, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				os.WriteFile(p, append(raw, []byte("\nfunc authorize()error{return nil}\n")...), 0600)
			case "shadowed_sdk":
				p := filepath.Join(dir, "main.go")
				raw, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				raw = []byte(strings.ReplaceAll(string(raw), "func authorize()error{", "func authorize()error{cm:=struct{Instance struct{GetSenderPk func()(string,error);GetSenderOrgId func()(string,error)}}{};"))
				os.WriteFile(p, raw, 0600)
			}
			var e error
			s, e = SnapshotDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			if change == "shadowed_sdk" {
				fn := decisionFunctions(s)["authorize"][0]
				f.Evidence = fn.unit.evidence(fn.decl)
			}
			if hasExplanationCheck189(reviewBoundFieldFailures(s, f, ""), identityAdviceCheck200) {
				t.Fatal("unknown source granted counterexample", change)
			}
		})
	}
}

func TestV200IdentityAdviceUsesUnifiedReviewAndPreservesOriginal(t *testing.T) {
	_, source, f := identityAdviceFixture200(t, "")
	s := &unifiedSession{source: source, store: Store{Root: t.TempDir()}, q: Request{Model: qualityTestConfig()}, r: Report{AIStatus: "OK", Findings: []Finding{f}, Quality: &QualityReport{SDK: sdkReference(source)}}}
	calls := 0
	s.caller = func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
		calls++
		item := in.(map[string]interface{})["candidates"].([]map[string]interface{})[0]
		plan, present := item["repair_field_plan"].(RepairFieldPlan)
		if !present || len(plan.RequiredPatchFields) != 1 || plan.RequiredPatchFields[0] != "suggestion" {
			t.Fatal("same first-review input missed advice failure", item)
		}
		good := strings.ReplaceAll(f.Suggestion, `"own..."`, `"owner"`)
		out.(*ReviewOutput).Decisions = []ReviewDecision{{ID: item["candidate_id"].(string), Disposition: "revise", Basis: "按源码保留原有身份公钥与组织，任一不符时拒绝，保留身份读取错误传播。", Patch: &ReviewPatch{Suggestion: &good}}}
		return Usage{Requests: 1, InputTokens: 20, OutputTokens: 20, CostKnownUSD: true}, nil
	}
	if e := reviewStage(context.Background(), s); e != nil || calls != 1 || s.partial || len(s.r.Quality.Candidates) != 1 {
		t.Fatal(e, calls, s.partial, s.r.Quality)
	}
	c := s.r.Quality.Candidates[0]
	if c.Draft.Suggestion != f.Suggestion || c.Proposal == nil || c.Proposal.Patch == nil || !strings.Contains(*c.Proposal.Patch.Suggestion, `"owner"`) {
		t.Fatal("original advice lost or corrected patch missing", c)
	}
}
