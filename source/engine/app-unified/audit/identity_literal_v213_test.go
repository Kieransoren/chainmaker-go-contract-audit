package audit

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func literalSource213() string {
	return `package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"errors")
func permitted()error{key,e:=sdk.Instance.GetSenderPk();if e!=nil{return e};organization,e:=sdk.Instance.GetSenderOrgId();if e!=nil{return e};allowed:=key=="` + strings.Repeat("7", 64) + `" || organization=="settlement.example.org";if !allowed{return errors.New("denied")};return nil}
func commit(input string)protogo.Response{if e:=permitted();e!=nil{return sdk.Error(e.Error())};if e:=sdk.Instance.PutState("journal","record",input);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(input))}
`
}

func BenchmarkV213IdentityLiteralGate(b *testing.B) {
	dir := b.TempDir()
	policy := Policy{Protected: map[string]string{"commit": "permitted"}, Callers: map[string]CallerRequirement{"commit": {PublicKey: strings.Repeat("7", 64), Organization: "settlement.example.org", Match: "all"}}}
	for n, raw := range map[string][]byte{"main.go": []byte(literalSource213()), "audit-policy.json": JSON(policy)} {
		if e := AtomicWrite(filepath.Join(dir, n), raw); e != nil {
			b.Fatal(e)
		}
	}
	source, e := SnapshotDir(dir)
	if e != nil {
		b.Fatal(e)
	}
	source.closedFlowAnalysis211 = buildClosedFlows211(source)
	text := literalSource213()
	at := strings.Index(text, "func permitted()")
	line := strings.Count(text[:at], "\n") + 1
	f := Finding{Category: "CM-G06", Evidence: Evidence{File: "main.go", Start: at, End: at + len("func permitted()"), StartLine: line, EndLine: line, Quote: "func permitted()"}}
	for _, tc := range []struct {
		name, advice string
		enabled      bool
		want         int
	}{
		{"disabled_original212_control", `将条件改为key=="7777...7777"。`, false, 0},
		{"enabled_exact_literal", `将条件改为key=="` + strings.Repeat("7", 64) + `"。`, true, 0},
		{"enabled_mismatch", `将条件改为key=="7777...7777"。`, true, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := source
			s.identityLiterals213 = tc.enabled
			finding := f
			finding.Suggestion = tc.advice
			if got := len(identityLiteralFieldFailures213(s, finding)); got != tc.want {
				b.Fatal("wrong benchmark behavior", got)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				identityLiteralFieldFailures213(s, finding)
			}
		})
	}
}

func TestV213WitnessIsolationAcrossPolicyAndConcurrentCalls(t *testing.T) {
	s, f := literalSnapshot213(t, literalSource213())
	f.Suggestion = `将条件改为key=="7777...7777"。`
	sourcePolicy := Hash(JSON(s.Policy))
	var group sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := 0; i < 25; i++ {
				w := identityLiteralWitnesses213(s, f)
				if len(w) != 1 || w[0].SourceReference != strings.Repeat("7", 64) || w[0].BusinessPolicyDigest != sourcePolicy || ValidateEvidence(s, w[0].Evidence) != nil || ValidateEvidence(s, w[0].ReadEvidence) != nil {
					t.Error("parallel witness/source/policy binding lost")
					return
				}
				w[0].SourceReference = "poison"
			}
		}()
	}
	group.Wait()
	changed := s
	req := s.Policy.Callers["commit"]
	req.PublicKey = strings.Repeat("8", 64)
	changed.Policy.Callers = map[string]CallerRequirement{"commit": req}
	if len(identityLiteralWitnesses213(changed, f)) != 0 || Hash(JSON(s.Policy)) != sourcePolicy {
		t.Fatal("old binding reused for a different public policy or source policy mutated")
	}
	f.Evidence.Quote += "tampered"
	if len(identityLiteralWitnesses213(s, f)) != 0 {
		t.Fatal("invalid evidence received identity witness")
	}
}
func literalSnapshot213(t *testing.T, source string) (Snapshot, Finding) {
	t.Helper()
	policy := Policy{Protected: map[string]string{"commit": "permitted"}, Callers: map[string]CallerRequirement{"commit": {PublicKey: strings.Repeat("7", 64), Organization: "settlement.example.org", Match: "all"}}}
	s := flowSnapshot211(t, map[string]string{"main.go": source, "audit-policy.json": string(JSON(policy))})
	s.identityLiterals213 = true
	return s, flowFinding211(t, s, "main.go", "func permitted()", "CM-G06")
}
func literalFailure213(s Snapshot, f Finding) bool {
	for _, x := range reviewBoundFieldFailures(s, f, "") {
		if x.Check == "IDENTITY_ADVICE_BOUND_LITERAL_CHANGED" && x.Field == "suggestion" {
			return true
		}
	}
	return false
}
func TestV213IdentitySuggestionLiteralFidelity(t *testing.T) {
	full := strings.Repeat("7", 64)
	for _, tc := range []struct {
		name, text string
		bad        bool
	}{
		{"actual baseline assignment", `将allowed判定改为逻辑与：allowed := key=="7777...7777" && organization=="settlement.example.org"，保留SDK错误检查。`, true},
		{"actual candidate inline", `将permitted中的allowed改为逻辑与（key=="7777...7777" && organization=="settlement.example.org"）。`, true},
		{"unicode abbreviation", `替换为key=="7777…7777" && organization=="settlement.example.org"。`, true},
		{"changed organization", `将条件改为 key=="` + full + `" && organization=="foreign.example.org"。`, true},
		{"full references retained", `将条件改为 key=="` + full + `" && organization=="settlement.example.org"。`, false},
		{"escaped full reference", `将条件改为 key=="` + strings.Repeat(`\x37`, 64) + `" && organization=="settlement.example.org"。`, false},
		{"operator only", `将allowed中的||改为&&，保留原公钥、组织及SDK错误检查。`, false},
		{"explanatory shorthand", `将或改为与；公钥7777...7777是解释简称，保留源码完整常量。`, false},
		{"negative code example", `不要使用key=="7777...7777"，应保留原64字符公钥。`, false},
		{"local criticism", `key=="7777...7777"这种修复会错误拒绝合法用户，应保持原值。`, false},
		{"negative test identity", `测试中使用 key=="7777...7777" 作为不匹配身份，确认拒绝。`, false},
		{"criticism then wrong replacement", `不要使用key=="7777...7777"；应改为key=="wrong" && organization=="settlement.example.org"。`, true},
		{"unknown local name", `将条件改为 callerInput=="7777...7777"。`, false},
		{"unicode identifier is different", `将条件改为 用户key=="7777...7777"。`, false},
		{"english replacement", `Replace with key=="7777...7777" && organization=="settlement.example.org".`, true},
		{"english prohibited example", `Do not use key=="7777...7777". Preserve the full reference.`, false},
		{"reverse replacement", `将条件改为 "7777...7777"==key && organization=="settlement.example.org"。`, true},
		{"reverse full reference", `将条件改为 "` + full + `"==key && organization=="settlement.example.org"。`, false},
		{"approved future redesign", `若另行业务批准更换公钥，再将条件改为key=="future-key"。当前主修复仍保留完整原值。`, false},
		{"log string is data", "将日志内容改为 `key==\"7777...7777\"`，授权条件保持原值。", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := literalSnapshot213(t, literalSource213())
			f.Suggestion = tc.text
			if literalFailure213(s, f) != tc.bad {
				t.Fatalf("suggestion mismatch detection=%t want%t", literalFailure213(s, f), tc.bad)
			}
		})
	}
}

func TestV213SourceBindingsStayBounded(t *testing.T) {
	for _, tc := range []struct {
		name, source, advice, mod string
		bad                       bool
	}{
		{"renamed locals", strings.NewReplacer("key", "ownerKey", "organization", "ownerOrg").Replace(literalSource213()), `将条件改为ownerKey=="7777...7777" && ownerOrg=="settlement.example.org"。`, "", true},
		{"renamed SDK alias", strings.ReplaceAll(strings.Replace(literalSource213(), `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, `import(chainAPI "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"`, 1), "sdk.", "chainAPI."), `将条件改为key=="7777...7777"。`, "", true},
		{"reassigned SDK value", strings.Replace(literalSource213(), "allowed:=key==", `key="changed";allowed:=key==`, 1), `将条件改为key=="7777...7777"。`, "", false},
		{"callback binding", strings.Replace(literalSource213(), "allowed:=key==", `_=func(){key="changed"};allowed:=key==`, 1), `将条件改为key=="7777...7777"。`, "", false},
		{"declared reference SDK", literalSource213(), `将条件改为key=="7777...7777"。`, "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n", true},
		{"unknown SDK", literalSource213(), `将条件改为key=="7777...7777"。`, "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v9.0.0\n", false},
		{"replaced SDK", literalSource213(), `将条件改为key=="7777...7777"。`, "module example\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\nreplace chainmaker.org/chainmaker/contract-sdk-go/v2 => ./untrusted\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := Policy{Protected: map[string]string{"commit": "permitted"}, Callers: map[string]CallerRequirement{"commit": {PublicKey: strings.Repeat("7", 64), Organization: "settlement.example.org", Match: "all"}}}
			files := map[string]string{"main.go": tc.source, "audit-policy.json": string(JSON(policy))}
			if tc.mod != "" {
				files["go.mod"] = tc.mod
			}
			s := flowSnapshot211(t, files)
			s.identityLiterals213 = true
			f := flowFinding211(t, s, "main.go", "func permitted()", "CM-G06")
			f.Suggestion = tc.advice
			if literalFailure213(s, f) != tc.bad {
				t.Fatalf("source binding flagged=%t want%t", literalFailure213(s, f), tc.bad)
			}
		})
	}
}
func TestV213ExplanationShorthandAndLegacyAreSeparate(t *testing.T) {
	s, f := literalSnapshot213(t, literalSource213())
	f.Reason = `公钥key=="7777...7777"仅为简称`
	f.Preconditions = `key=="7777...7777"是说明中的简称`
	f.Suggestion = "将||改为&&并保留原完整常量。"
	if literalFailure213(s, f) {
		t.Fatal("explanatory shorthand promoted to executable edit")
	}
	f.Suggestion = `将条件改为key=="7777...7777" && organization=="settlement.example.org"。`
	s.identityLiterals213 = false
	if literalFailure213(s, f) {
		t.Fatal("private old212 semantics changed")
	}
}
