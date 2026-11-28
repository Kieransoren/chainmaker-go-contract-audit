package audit

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV222RecordedSDKPathPrerequisites(t *testing.T) {
	raw, e := os.ReadFile(filepath.Join("testdata", "v222", "sdk_path.json"))
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID     string `json:"case_id"`
		Method string `json:"method"`
		Digest string `json:"source_digest"`
		Files  map[string]struct {
			SHA   string `json:"sha256"`
			Bytes []byte `json:"bytes"`
		} `json:"source_files"`
		Finding Finding `json:"finding"`
		Basis   string  `json:"basis"`
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2 {
		t.Fatal("fixture coverage")
	}
	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			dir := t.TempDir()
			for n, f := range tc.Files {
				if Hash(f.Bytes) != f.SHA {
					t.Fatal("source pin", n)
				}
				if e := AtomicWrite(filepath.Join(dir, n), f.Bytes); e != nil {
					t.Fatal(e)
				}
			}
			session := &unifiedSession{q: Request{Path: dir}, r: Report{Quality: &QualityReport{}}}
			if e := snapshotStage(context.Background(), session); e != nil {
				t.Fatal(e)
			}
			s := session.source
			if s.Digest != tc.Digest || ValidateEvidence(s, tc.Finding.Evidence) != nil {
				t.Fatal("source/evidence mismatch")
			}
			for _, c := range []struct{ name, suffix, check string }{
				{"missing", "", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
				{"source_method_nil", "；sdk.Instance." + tc.Method + "返回nil错误。", ""},
				{"explicit_denial", "；无需sdk.Instance." + tc.Method + "返回nil错误。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_DENIED"},
				{"wrong_alias", "；other.Instance." + tc.Method + "返回nil错误。", "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_UNSPECIFIED"},
			} {
				t.Run(c.name, func(t *testing.T) {
					f := tc.Finding
					f.Preconditions += c.suffix
					found := false
					for _, failure := range reviewBoundFieldFailures(s, f, tc.Basis) {
						if strings.HasPrefix(failure.Check, "SOURCE_EFFECT_SDK_SUCCESS_PRECONDITION_") {
							if c.check == "" {
								t.Fatal("correct nil assumption rejected", failure)
							}
							found = found || failure.Check == c.check
						}
					}
					if c.check != "" && !found {
						t.Fatal("actual unqualified effect escaped", c.check)
					}
				})
			}
		})
	}
}

func TestV222SDKPathSourceControls(t *testing.T) {
	imports := `import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")`
	direct := `type C struct{};func(*C)Save(raw string)protogo.Response{err:=sdk.Instance.PutStateByte("n","k",[]byte(raw));if err!=nil{return sdk.Error("write")};sdk.Instance.Debugf("after");return sdk.Success([]byte(raw))}`
	helper := `func fee()string{return "prefix"};func record(raw string)protogo.Response{return persist(fee()+raw)};func persist(value string)protogo.Response{if e:=sdk.Instance.PutState("n","k",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}`
	for _, c := range []struct {
		name, source, quote, category, method string
		known                                 bool
	}{
		{"receiver_nonterminal", direct, `PutStateByte`, "CM-G05", "PutStateByte", true},
		{"ordinary_nonterminal", strings.Replace(direct, `type C struct{};func(*C)Save`, `func Save`, 1), `PutStateByte`, "CM-G03", "PutStateByte", true},
		{"zero_arg_helper_delegate", helper, `func fee()`, "CM-G02", "PutState", true},
		{"unrelated_main_fatal", "import \"log\"\n" + direct + "\n" + `func main(){log.Fatal("unrelated")}`, `PutStateByte`, "CM-G05", "PutStateByte", true},
		{"guard_wrong_error", strings.Replace(direct, `if err!=nil`, `other:=error(nil);if other!=nil`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"error_reset_before_guard", strings.Replace(direct, `if err!=nil`, `err=nil;if err!=nil`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"failure_returns_success", strings.Replace(direct, `return sdk.Error("write")`, `return sdk.Success(nil)`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"goto_bypass", `type C struct{};func(*C)Save(raw string)protogo.Response{goto done;if err:=sdk.Instance.PutStateByte("n","k",[]byte(raw));err!=nil{return sdk.Error("write")};done:return sdk.Success([]byte(raw))}`, `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"deferred_callback", strings.Replace(direct, `err:=sdk.Instance`, `defer func(){}();err:=sdk.Instance`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"shadow_sdk", strings.Replace(direct, `err:=sdk.Instance`, `sdk:=struct{Instance interface{PutStateByte(string,string,[]byte)error;Debugf(string,...interface{})}}{};err:=sdk.Instance`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"duplicate_same_method", strings.Replace(direct, `err:=sdk.Instance`, `_=sdk.Instance.PutStateByte("other","key",nil);err:=sdk.Instance`, 1), `PutStateByte`, "CM-G05", "PutStateByte", false},
		{"recursive_delegate", strings.Replace(helper, `return persist(fee()+raw)`, `return record(fee()+raw)`, 1), `func fee()`, "CM-G02", "PutState", false},
		{"helper_multiple_callers", helper + "\n" + `func another()string{return fee()}`, `func fee()`, "CM-G02", "PutState", false},
		{"unrelated_helper_call", strings.Replace(helper, `return persist(fee()+raw)`, `sdk.Instance.Debugf(fee());return persist(raw)`, 1), `func fee()`, "CM-G02", "PutState", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := flowSnapshot211(t, map[string]string{"main.go": "package p\n" + imports + "\n" + c.source})
			s := currentSnapshot207(t, old)
			f := flowFinding211(t, s, "main.go", c.quote, c.category)
			d := sourceSDKDependency216(s, f)
			if (d != nil) != c.known {
				t.Fatalf("known=%t dependency=%s", c.known, JSON(d))
			}
			if d != nil {
				if d.SourceDigest != s.Digest || d.SDKMethod != c.method || ValidateEvidence(s, d.WriteEvidence) != nil || ValidateEvidence(s, d.ErrorGuard) != nil || ValidateEvidence(s, d.Success) != nil {
					t.Fatal("source proof not pinned")
				}
			}
		})
	}
}
