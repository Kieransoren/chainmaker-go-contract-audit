package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const factPrefix = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"strconv")
func decode(raw string)(int64,error){return strconv.ParseInt(raw,10,64)}
func store(v string)any{if e:=sdk.Instance.PutState("k","f",v);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(v))}
`

func numericFactFixture(t *testing.T, kind string, before bool) (Snapshot, Finding, NumericTrace) {
	t.Helper()
	body := `n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};q:=` + kind + `(n);if q<1 || q>120{return sdk.Error("range")};return store(strconv.FormatInt(int64(q),10))`
	if before {
		body = `n,e:=decode(raw);if e!=nil{return sdk.Error(e.Error())};if n<1 || n>120{return sdk.Error("range")};q:=` + kind + `(n);return store(strconv.FormatInt(int64(q),10))`
	}
	s := fixture(t, factPrefix+`func record(raw string)any{`+body+`}`, "")
	facts := buildSourceFacts(s)
	if len(facts.Numeric) != 1 {
		t.Fatal("numeric shape not recognized", factCheckSummary(s))
	}
	n := facts.Numeric[0]
	return s, Finding{Category: "CM-G05", Evidence: n.Evidence, Reason: "先窄化再校验原始范围", Suggestion: "先检查原始数值范围，保留解析错误处理"}, n
}

func TestSourceArithmeticSeparatesParsingNarrowingAndGuardAcceptance(t *testing.T) {
	for _, kind := range []string{"int8", "int16", "int32"} {
		t.Run(kind, func(t *testing.T) {
			_, _, n := numericFactFixture(t, kind, false)
			input := map[string]string{"int8": "257", "int16": "65537", "int32": "4294967297"}[kind]
			if r := n.evaluate(input); !r.Parsed || !r.Passes || r.Converted != "1" {
				t.Fatal(r)
			}
			if r := n.evaluate("9223372036854775808"); r.Parsed || r.Passes {
				t.Fatal("overflow parse accepted", r)
			}
		})
	}
	_, _, n := numericFactFixture(t, "int8", false)
	for _, v := range []struct {
		in, out string
		pass    bool
	}{{"385", "-127", false}, {"-127", "-127", false}, {"-255", "1", true}, {"376", "120", true}, {"1000", "-24", false}, {"256", "0", false}, {"120", "120", true}} {
		if r := n.evaluate(v.in); r.Converted != v.out || r.Passes != v.pass {
			t.Fatal(v, r)
		}
	}
	_, _, safe := numericFactFixture(t, "int8", true)
	if safe.evaluate("257").Passes || !safe.evaluate("120").Passes {
		t.Fatal("original guard ignored")
	}
}

func TestNumericProofRefusesUnsupportedTransformsAndMissingErrorChecks(t *testing.T) {
	s, _, _ := numericFactFixture(t, "int8", false)
	var source string
	for _, file := range s.Manifest.Files {
		if strings.HasSuffix(file.Path, ".go") {
			source = string(file.Data)
		}
	}
	for _, variant := range []string{
		strings.Replace(source, `if e!=nil{return sdk.Error(e.Error())};q:=`, `q:=`, 1),
		strings.Replace(source, `q:=int8(n)`, `q:=int8(n+1)`, 1),
		strings.Replace(source, `ParseInt(raw,10,64)`, `ParseInt(raw+"0",10,64)`, 1),
		strings.Replace(source, `q<1 || q>120`, `q<1 && q>120`, 1),
		strings.Replace(source, `q:=int8(n)`, `int8:=func(x int64)int64{return x};q:=int8(n)`, 1),
	} {
		if got := buildSourceFacts(fixture(t, variant, "")); len(got.Numeric) != 0 {
			t.Fatal("unsupported source asserted a proof", got.Numeric)
		}
	}
}

func TestWrongExamplesAndReviewerBasisAreBlockedWithoutChangingEvidence(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", false)
	f.Reason = "如 257、-127、385 等回绕到合法区间并通过检查"
	if got := strings.Join(factualChecks(s, f), ","); !strings.Contains(got, "EXAMPLE_REJECTED") {
		t.Fatal(got)
	}
	f.Reason = "先窄化使原始范围可被绕过，例如 257、376、-255"
	if got := factualChecks(s, f); len(got) != 0 {
		t.Fatal(got)
	}
	d := ReviewDecision{ID: "one", Disposition: "accept", Basis: "385→129，因此绕过范围检查"}
	c := CandidateRecord{ID: "one", Original: f, Draft: f}
	out, e := applyReview(s, []CandidateRecord{c}, ReviewOutput{Decisions: []ReviewDecision{d}}, sdkReference(s))
	if e != nil || out[0].Disposition != "unresolved" || out[0].Draft.Evidence != f.Evidence {
		t.Fatal(e, out)
	}
}

func TestPluralRejectedExamplesDoNotBecomeBypassClaims(t *testing.T) {
	s, f, _ := numericFactFixture(t, "int8", true)
	f.Reason = "能改变数值的样例（如 256→0、384→-128）均未通过范围校验，属于被拒绝输入而非绕过"
	if got := factualChecks(s, f); len(got) > 0 {
		t.Fatal("correct rejection rationale blocked", got)
	}
	f.Reason = "如 1→1、120→120 均未通过范围检查"
	if got := strings.Join(factualChecks(s, f), ","); !strings.Contains(got, "REJECTION_CLAIM_CONTRADICTS") {
		t.Fatal("false rejection claim accepted", got)
	}
}

func TestGlobalOrderCheckUsesPackageBindingAndActualStatementOrder(t *testing.T) {
	s := fixture(t, factPrefix+`var memo string
func record(raw string)any{v:=memo+raw;memo=raw;return store(v)}`, "")
	facts := buildSourceFacts(s)
	if len(facts.Orders) != 1 || !facts.Orders[0].AssignmentBeforeCall {
		t.Fatal(facts)
	}
	f := Finding{Category: "CM-G03", Evidence: facts.Orders[0].Evidence, Reason: "memo 在写入后更新"}
	if len(factualChecks(s, f)) == 0 {
		t.Fatal("reversed sequence accepted")
	}
	f.Reason = "memo 在写入前更新；状态调用失败不能证明写入提交"
	if len(factualChecks(s, f)) != 0 {
		t.Fatal("correct source order rejected")
	}
	shadow := fixture(t, factPrefix+`var memo string
func record(raw string)any{memo:=raw;memo=raw;return store(memo)}`, "")
	if len(buildSourceFacts(shadow).Orders) != 0 {
		t.Fatal("local shadow treated as package mutation")
	}
}

func TestAuthorizationPositionReferenceDoesNotRelaxNewStateAdvice(t *testing.T) {
	s := fixture(t, factPrefix+`func authorize()error{return nil}
func record(raw string)any{if e:=authorize();e!=nil{return sdk.Error(e.Error())};return store(raw)}`, `{"protected_methods":{"record":"authorize"}}`)
	f := Finding{Category: "CM-G06", Suggestion: "将条件改为逻辑或，在任何 PutState 之前完成校验"}
	if !positionalStateMentionOnly(s, f, sdkReference(s)) {
		t.Fatal("checked existing write not recognized")
	}
	for _, advice := range []string{"新增 sdk.Instance.PutState(\"k\",\"f\",\"v\")", "先 GetState 再 PutState 之前鉴权"} {
		f.Suggestion = advice
		if positionalStateMentionOnly(s, f, sdkReference(s)) {
			t.Fatal("new state advice bypassed obligation")
		}
	}
	bad := fixture(t, strings.Replace(factPrefix, `if e:=sdk.Instance.PutState("k","f",v);e!=nil{return sdk.Error(e.Error())}`, `_=sdk.Instance.PutState("k","f",v)`, 1), "")
	f.Suggestion = "在 PutState 之前鉴权"
	if positionalStateMentionOnly(bad, f, sdkReference(bad)) {
		t.Fatal("unchecked write exempted")
	}
	if len(sdkTextChecks(s, "使用 sdk.Instance.GetSenderId 校验身份", sdkReference(s))) == 0 {
		t.Fatal("bare fabricated method accepted")
	}
}

// Explicit, opt-in historical response replay. No network or new model result.
func TestHistoricQualityResponseReplay(t *testing.T) {
	root := os.Getenv("AUDIT_QUALITY_REPLAY_ROOT")
	if root == "" {
		t.Skip("opt-in archived response replay")
	}
	var all map[string][]struct {
		ID     string `json:"case_id"`
		Base   string `json:"base_case_id"`
		Report Report `json:"report"`
	}
	old := filepath.Join(root, "outputs/unified-comparison-v1.1.0/live/20261028-233234-088675/normalized-outputs.json")
	raw, e := os.ReadFile(old)
	if e != nil || json.Unmarshal(raw, &all) != nil {
		t.Fatal("replay source unavailable", e)
	}
	rows := []map[string]interface{}{}
	for _, item := range all["formal"] {
		calls := item.Report.Quality.Calls
		at := 0
		caller := func(_ context.Context, _ ModelConfig, _ string, _ interface{}, out interface{}) (Usage, error) {
			if at >= len(calls) {
				return Usage{}, fmt.Errorf("unrecorded stage")
			}
			tape := calls[at]
			at++
			return Usage{}, json.Unmarshal([]byte(tape.RawOutput), out)
		}
		r, e := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: filepath.Join(root, "comparison-data/contracts", item.Base), Project: item.Base, Mode: "audit", Model: qualityTestConfig()}, caller)
		if e != nil {
			t.Fatal(item.ID, e)
		}
		rows = append(rows, map[string]interface{}{"case_id": item.ID, "execution": r.Quality.Execution, "findings": r.Findings, "candidates": r.Quality.Candidates, "diagnostics": r.Diagnostics, "source_executed": r.Quality.SourceExecuted})
		want := "COMPLETE"
		if strings.HasSuffix(item.ID, "7473f11c7565") || strings.HasSuffix(item.ID, "6b1c873e320b") {
			want = "PARTIAL"
		}
		if r.Quality.Execution != want {
			t.Errorf("%s got %s want %s", item.ID, r.Quality.Execution, want)
		}
	}
	if path := os.Getenv("AUDIT_QUALITY_REPLAY_OUT"); path != "" {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(JSON(rows))
		ce := f.Close()
		if e != nil || ce != nil {
			t.Fatal(e, ce)
		}
	}
}
