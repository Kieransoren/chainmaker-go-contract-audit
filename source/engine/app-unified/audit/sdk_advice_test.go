package audit

import (
	"reflect"
	"strings"
	"testing"
)

func sdkReviewFieldFixture() (Snapshot, Finding, SDKReference) {
	quote := `cm.Instance.PutState("notes","display",note)`
	source := "package demo\nimport cm \"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk\"\nfunc Save(note string){\n" + quote + "\n}"
	s := Snapshot{Manifest: Manifest{Files: []File{
		{Path: "records/store.go", Data: []byte(source)},
		{Path: "go.mod", Data: []byte("module example\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n")},
	}}}
	start := strings.Index(source, quote)
	f := Finding{Origin: "RULE", Category: "CM-G04", Reason: "调用结果未被读取，失败可能被忽略。", Suggestion: "接收并检查错误，再决定业务成功响应。",
		Evidence: Evidence{File: "records/store.go", Start: start, End: start + len(quote), StartLine: 4, EndLine: 4, Quote: quote}}
	f.ID = FindingID(f)
	return s, f, sdkReference(s)
}

func TestSDKReviewFieldTypes(t *testing.T) {
	s, f, ref := sdkReviewFieldFixture()
	bad := `if cause := cm.Instance.PutState("notes","display",note); cause != nil { return cm.Error(cause) }`
	for _, tc := range []struct {
		name, text string
		invalid    bool
	}{
		{"actual_sdk_error", bad, true},
		{"fenced_go", "```go\n" + bad + "\n```", true},
		{"string_literal", strings.Replace(bad, "cm.Error(cause)", `cm.Error("failed")`, 1), false},
		{"string_method", strings.Replace(bad, "cm.Error(cause)", "cm.Error(cause.Error())", 1), false},
		{"multiple_results", `_, cause := cm.Instance.GetState("notes","display"); return cm.Error(cause)`, true},
		{"string_result", `val, _ := cm.Instance.GetState("notes","display"); return cm.Error(val)`, false},
		{"inner_string", `cause := cm.Instance.PutState("a","b","v"); if cause != nil {cause := "save"; return cm.Error(cause)}`, false},
		{"unknown_package", strings.ReplaceAll(bad, "cm.", "other."), false},
		{"unknown_method", strings.Replace(bad, "PutState", "CustomSave", 1), false},
		{"hidden_alias", "cm := other; " + bad, false},
		{"prose_describing_failure", "不要使用以下错误建议\n```go\n" + bad + "\n```", false},
		{"no_error_operation", `return cm.Error("example")`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := invalidSDKErrorAdvice(s, f.Evidence, tc.text, ref); got != tc.invalid {
				t.Fatalf("invalid %v, want %v", got, tc.invalid)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*SDKReference)
	}{
		{"unknown_version", func(r *SDKReference) { r.DeclaredVersion = "v9.9.9" }},
		{"unknown_interface", func(r *SDKReference) { r.InterfaceSHA = "unknown" }},
		{"sdk_replaced", func(r *SDKReference) { r.Status = "SDK_REPLACEMENT_NOT_VERIFIED" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ref
			tc.change(&r)
			if invalidSDKErrorAdvice(s, f.Evidence, bad, r) {
				t.Fatal("unsupported version was bound")
			}
		})
	}
}

func TestSDKReviewFieldDecision(t *testing.T) {
	s, f, ref := sdkReviewFieldFixture()
	imperative := "接收并检查错误"
	bad := `if err := cm.Instance.PutState("k","f","v"); err != nil {return cm.Error(err)}`
	valid := strings.Replace(bad, "cm.Error(err)", "cm.Error(err.Error())", 1)
	causal := "写入失败时，函数仍会返回成功。"
	for _, tc := range []struct {
		name           string
		reason, advice string
		want           []string
	}{
		{"independent_errors", imperative, bad, []string{sdkAdviceArgument, sdkAdviceReason}},
		{"reason_only", imperative, valid, []string{sdkAdviceReason}},
		{"advice_only", causal, bad, []string{sdkAdviceArgument}},
		{"valid_revision", causal, valid, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ReviewPatch{Reason: &tc.reason, Suggestion: &tc.advice}
			if got := checkedRulePatch(s, f, &p, ref); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("checks %v, want %v", got, tc.want)
			}
		})
	}
}
