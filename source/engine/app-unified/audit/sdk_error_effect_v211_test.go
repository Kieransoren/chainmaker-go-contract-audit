package audit

import (
	"strings"
	"testing"
)

func TestV211SDKErrorDoesNotCertifyNoApplication(t *testing.T) {
	source := `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(raw string)protogo.Response{_=sdk.Instance.PutState("journal","record",raw);return sdk.Success([]byte(raw))}
`
	s := flowSnapshot211(t, map[string]string{"main.go": source})
	f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("journal","record",raw)`, "CM-G04")
	for _, tc := range []struct {
		phrase string
		bad    bool
	}{
		{"PutState失败时并未存储成功，却仍可能返回成功响应。", true},
		{"PutState返回非nil错误，所以没有应用状态。", true},
		{"PutState失败就不会写入。", true},
		{"PutState失败，可能没有写入。", false},
		{"PutState失败不能说明没有写入。", false},
		{"不能认为PutState失败时没有应用。", false},
		{"PutState失败时没有应用的说法不成立。", false},
		{"如果PutState在实际写入前返回错误，则没有应用。", false},
		{"PutState失败可能掩盖持久化失败。", false},
		{"可能有日志差异。PutState失败就没有应用。", true},
		{"不能认为PutState失败就没有应用；但PutState失败时并未持久化成功。", true},
		{"PutState failed so no state was written.", true},
	} {
		t.Run(tc.phrase, func(t *testing.T) {
			for _, field := range []string{"reason", "preconditions", "suggestion", "basis"} {
				g := f
				basis := ""
				switch field {
				case "reason":
					g.Reason = tc.phrase
				case "preconditions":
					g.Preconditions = tc.phrase
				case "suggestion":
					g.Suggestion = tc.phrase
				case "basis":
					basis = tc.phrase
				}
				found := false
				for _, failure := range reviewBoundFieldFailures(s, g, basis) {
					found = found || failure.Check == "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN" && failure.Field == field
				}
				if found != tc.bad {
					t.Fatalf("field%s checked=%t want%t", field, found, tc.bad)
				}
			}
		})
	}
	s.closedFlows211 = false
	f.Reason = "PutState失败时并未存储成功"
	for _, failure := range reviewBoundFieldFailures(s, f, "") {
		if strings.Contains(failure.Check, "NO_APPLICATION") {
			t.Fatal("legacy policy changed")
		}
	}
}

func TestV211SDKEffectTargetsExcludeParsingAndIncludeReceiverWrites(t *testing.T) {
	source := `package p
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func parse(raw string)(int,error){return strconv.Atoi(raw)}
func commit(raw string)protogo.Response{n,e:=parse(raw);if e!=nil{return sdk.Error(e.Error())};_=sdk.Instance.PutState("k","f",strconv.Itoa(n));return sdk.Success(nil)}
`
	for _, tc := range []struct {
		name, code, phrase string
		want               bool
	}{
		{"parse fails before write", source, "parse失败时没有写入。", false},
		{"SDK has uncertain application", source, "PutState失败时没有写入。", true},
		{"receiver SDK write", strings.Replace(source, "func commit", "type C struct{}\nfunc(*C)commit", 1), "PutState失败时没有写入。", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"main.go": tc.code})
			f := flowFinding211(t, s, "main.go", `sdk.Instance.PutState("k","f",strconv.Itoa(n))`, "CM-G04")
			f.Reason = tc.phrase
			found := false
			for _, v := range reviewBoundFieldFailures(s, f, "") {
				found = found || v.Check == "STATE_SDK_ERROR_NO_APPLICATION_UNPROVEN"
			}
			if found != tc.want {
				t.Fatalf("write binding=%t want%t", found, tc.want)
			}
		})
	}
}
