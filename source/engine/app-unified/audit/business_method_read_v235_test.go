package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const methodSource235 = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type readerType struct{}
func(readerType)peek(id string)(string,error){return sdk.Instance.GetState("used",id)}
func InvokeContract(method string)protogo.Response{return settle("receipt","value")}
func settle(receiptID,value string)protogo.Response{
r:=readerType{};used,e:=r.peek(receiptID);if e!=nil{return sdk.Error(e.Error())};if used!=""{return sdk.Error("duplicate")};
if e:=sdk.Instance.PutState("used",receiptID,"1");e!=nil{return sdk.Error(e.Error())};
if e:=sdk.Instance.PutState("settlements","item",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}
`

func methodFixture235(t *testing.T, text string, enabled bool) (string, Snapshot) {
	t.Helper()
	dir, _ := qualityFixture(t, text)
	for name, data := range map[string]string{"go.mod": "module test\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n",
		"audit-policy.json": `{"replay_protection":{"settle":{"identifier_parameter":"receiptID","marker_namespace":"used"}}}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.replayMethods235 = enabled
	return dir, s
}

func TestV235StatelessMethodBindsAllEvidenceAndKeepsOldUnknown(t *testing.T) {
	_, s := methodFixture235(t, methodSource235, true)
	c := checkReplayRequirements(s)
	if len(c) != 1 || c[0].SourceStatus != "GUARD_AND_MARKER_PRESENT" || c[0].ToolVersion != ReplayMethodsVersion235 || len(c[0].ResolvedReads) != 1 {
		t.Fatal(string(JSON(c)))
	}
	w := c[0].ResolvedReads[0]
	if w.Receiver235 == nil || w.Receiver235.SourceDigest != s.Digest || w.Receiver235.TypeName != "readerType" || !boundReplayCheckVersion226(s, c[0]) {
		t.Fatal(string(JSON(w)))
	}
	for _, e := range []Evidence{w.Call, w.Helper, w.SDKRead, w.Receiver235.Type, w.Receiver235.Initializer} {
		if err := ValidateEvidence(s, e); err != nil {
			t.Fatal(err)
		}
	}
	s.replayMethods235 = false
	old := checkReplayRequirements(s)
	if len(old) != 1 || old[0].SourceStatus != "UNSUPPORTED_FLOW" || len(old[0].ResolvedReads) != 0 || boundReplayCheckVersion226(s, c[0]) {
		t.Fatal(string(JSON(old)))
	}
}

func TestV235MethodNegativeControlsDoNotBorrowTransparentRead(t *testing.T) {
	for _, row := range []struct{ name, from, to, want string }{
		{"hidden_write", `return sdk.Instance.GetState("used",id)`, `_=sdk.Instance.PutState("x","y","z");return sdk.Instance.GetState("used",id)`, "UNSUPPORTED_FLOW"},
		{"drop_error", `return sdk.Instance.GetState("used",id)`, `v,_:=sdk.Instance.GetState("used",id);return v,nil`, "UNSUPPORTED_FLOW"},
		{"fixed_key", `GetState("used",id)`, `GetState("used","constant")`, "UNSUPPORTED_FLOW"},
		{"wrong_namespace", `GetState("used",id)`, `GetState("other",id)`, "DECLARED_GUARD_MISSING"},
		{"pointer_method", `func(readerType)peek`, `func(*readerType)peek`, "UNSUPPORTED_FLOW"},
		{"stateful_receiver", `type readerType struct{}`, `type readerType struct{secret string}`, "UNSUPPORTED_FLOW"},
		{"embedded_receiver", `type readerType struct{}`, `type base struct{};type readerType struct{base}`, "UNSUPPORTED_FLOW"},
		{"type_alias", `type readerType struct{}`, `type readerType = struct{}`, "UNSUPPORTED_FLOW"},
		{"local_alias", `r:=readerType{};used,e:=r.peek`, `r:=readerType{};alias:=r;used,e:=alias.peek`, "UNSUPPORTED_FLOW"},
		{"reassignment", `r:=readerType{};used,e:=r.peek`, `r:=readerType{};r=readerType{};used,e:=r.peek`, "UNSUPPORTED_FLOW"},
		{"address_escape", `r:=readerType{};used,e:=r.peek`, `r:=readerType{};escape(&r);used,e:=r.peek`, "UNSUPPORTED_FLOW"},
		{"constructor", `r:=readerType{};`, `r:=makeReader();`, "UNSUPPORTED_FLOW"},
		{"pointer_literal", `r:=readerType{};`, `r:=&readerType{};`, "UNSUPPORTED_FLOW"},
		{"method_value", `used,e:=r.peek(receiptID)`, `f:=r.peek;used,e:=f(receiptID)`, "UNSUPPORTED_FLOW"},
		{"error_ignored_by_caller", `if e!=nil{return sdk.Error(e.Error())};if used`, `if used`, "UNSUPPORTED_FLOW"},
		{"receiver_reused", `used,e:=r.peek(receiptID)`, `_,_=r.peek(receiptID);used,e:=r.peek(receiptID)`, "UNSUPPORTED_FLOW"},
		{"recursive", `return sdk.Instance.GetState("used",id)`, `return readerType{}.peek(id)`, "UNSUPPORTED_FLOW"},
		{"function_field", `type readerType struct{}`, `type readerType struct{peek func(string)(string,error)}`, "UNSUPPORTED_FLOW"},
		{"early_marker_write", `r:=readerType{};`, businessMark + `r:=readerType{};`, "UNSUPPORTED_FLOW"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, s := methodFixture235(t, strings.Replace(methodSource235, row.from, row.to, 1), true)
			c := checkReplayRequirements(s)
			if len(c) != 1 || c[0].SourceStatus != row.want {
				t.Fatalf("want%s: %s", row.want, JSON(c))
			}
			if row.name == "wrong_namespace" && (c[0].ToolVersion != ReplayMethodsVersion235 || len(c[0].Causes) != 1 || c[0].Causes[0].Code != "MARKER_READ_MISSING") {
				t.Fatal(string(JSON(c)))
			}
		})
	}
}

func TestV235SourceAndPolicyBytesAreRequired(t *testing.T) {
	for _, mode := range []string{"digest", "go_bytes", "policy_bytes"} {
		t.Run(mode, func(t *testing.T) {
			_, s := methodFixture235(t, methodSource235, true)
			if mode == "digest" {
				s.Digest = "stale"
			} else {
				for i := range s.Manifest.Files {
					f := &s.Manifest.Files[i]
					if mode == "go_bytes" && strings.HasSuffix(f.Path, ".go") || mode == "policy_bytes" && f.Path == "audit-policy.json" {
						f.Data = append(f.Data, ' ')
						break
					}
				}
			}
			c := checkReplayRequirements(s)
			if len(c) != 1 || c[0].SourceStatus != "UNSUPPORTED_FLOW" || len(c[0].ResolvedReads) != 0 {
				t.Fatal(string(JSON(c)))
			}
		})
	}
}

func TestV235NamedReceiverAndCrossFileTypeAreSourceBound(t *testing.T) {
	text := strings.Replace(methodSource235, `func(readerType)peek`, `func(unused readerType)peek`, 1)
	dir, _ := methodFixture235(t, strings.Replace(text, `type readerType struct{}`, ``, 1), true)
	if err := os.WriteFile(filepath.Join(dir, "types.go"), []byte("package p\ntype readerType struct{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := SnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.replayMethods235 = true
	c := checkReplayRequirements(s)
	if len(c) != 1 || c[0].SourceStatus != "GUARD_AND_MARKER_PRESENT" || c[0].ResolvedReads[0].Receiver235.Type.File != "types.go" {
		t.Fatal(string(JSON(c)))
	}
}

func TestV235KnownReceiverSourceUnifiedRunKeepsHumanAndPatchGates(t *testing.T) {
	dir, _ := methodFixture235(t, methodSource235, true)
	for _, legacy := range []bool{false, true} {
		calls := 0
		caller := func(_ context.Context, _ ModelConfig, p string, in, out interface{}) (Usage, error) {
			calls++
			if calls == 1 {
				out.(*ModelOutput).Findings = []ModelFinding{}
				return Usage{Requests: 1}, nil
			}
			out.(*ReviewOutput).Decisions = []ReviewDecision{}
			v := in.(map[string]interface{})
			checks := v["business_checks"].([]BusinessCheck)
			c := checks[0]
			want := "GUARD_AND_MARKER_PRESENT"
			disposition := "source_consistent"
			if legacy {
				want = "UNSUPPORTED_FLOW"
				disposition = "unresolved"
			}
			if c.SourceStatus != want {
				t.Fatalf("legacy%t: %s", legacy, JSON(c))
			}
			out.(*ReviewOutput).BusinessDecisions = []BusinessDecision{{ID: c.ID, Disposition: disposition, Basis: "原始源码先读取同一标识并检查错误，再拒绝非空标记，之后检查两次写入错误。", Preconditions: "仅限所示源码条件路径，SDK错误为nil；未验证链上提交或并发。", Suggestion: "保持原有GetState和PutState错误检查，未形成或执行补丁。", EvidenceIDs: []string{c.ID}}}
			return Usage{Requests: 1}, nil
		}
		r, err := runUnified(context.Background(), Store{Root: t.TempDir()}, Request{Path: dir, Project: "methods235", Mode: "audit", Model: qualityTestConfig(), LegacyReplayMethodsForEvaluation: legacy}, caller)
		if err != nil || calls != 2 || r.Quality.Semantics != "UNREVIEWED" || r.Quality.FixVerification != "NOT_TESTED" || r.Gate != "REVIEW_REQUIRED" {
			t.Fatal(err, calls, string(JSON(r)))
		}
		want := "COMPLETE"
		if legacy {
			want = "PARTIAL"
		}
		if r.Quality.Execution != want {
			t.Fatal(want, string(JSON(r)))
		}
	}
}
