package audit

import (
	"strings"
	"testing"
)

func TestUnsignedSumSourceResponse(t *testing.T) {
	const source = `package p
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type C struct{}
func(c *C) record() protogo.Response {
a:=sdk.Instance.GetArgs()
left,err:=strconv.ParseUint(string(a["first"]),10,16)
if err!=nil{return sdk.Error(err.Error())}
right,err:=strconv.ParseUint(string(a["second"]),10,16)
if err!=nil{return sdk.Error(err.Error())}
total:=uint16(left)+uint16(right)
if uint64(total)>65535{return sdk.Error("range")}
value:=strconv.FormatUint(uint64(total),10)
if err:=sdk.Instance.PutState("k",string(a["id"]),value);err!=nil{return sdk.Error(err.Error())}
return sdk.Success([]byte(value))
}`
	for _, tc := range []struct {
		name, before, after string
		bind                bool
	}{
		{"checked_response", "", "", true},
		{"higher_width", ">65535", ">64000", false},
		{"other_write_value", `,value);err!=nil`, `,"constant");err!=nil`, false},
		{"other_response", `[]byte(value)`, `[]byte("constant")`, false},
		{"same_input", `a["second"]`, `a["first"]`, false},
		{"inconsistent_parse_width", `a["second"]),10,16`, `a["second"]),10,32`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := source
			if tc.before != "" {
				text = strings.Replace(text, tc.before, tc.after, 1)
			}
			s := flowSnapshot211(t, map[string]string{"p.go": text, "go.mod": "module p\ngo 1.18\nrequire chainmaker.org/chainmaker/contract-sdk-go/v2 v2.3.4\n"})
			s.sdkPathIndex222 = buildSDKPathIndex222(s)
			f := flowFinding211(t, s, "p.go", "uint16(left)+uint16(right)", "CM-G05")
			p := bindUnsignedSumResponse(s, f)
			if (p != nil) != tc.bind {
				t.Fatal("wrong source proof presence")
			}
			if p != nil && (p.Width != 16 || p.Max != 65535 || ValidateEvidence(s, p.Write) != nil || p.Format.Start >= p.Write.Start) {
				t.Fatal("bad bound arithmetic and write spans")
			}
			f.Reason, f.Preconditions = "越界总和被写入并返回。", "PutState 成功。"
			if (len(unsignedSumResponseFailures(s, f, "")) == 2) != tc.bind {
				t.Fatal("wrong claim disposition")
			}
			f.Reason, f.Preconditions = "回绕值的十进制文本用作 PutState 参数。", "PutState 返回 nil，且相关调用正常结束。"
			if len(unsignedSumResponseFailures(s, f, "")) != 0 {
				t.Fatal("bounded source claim rejected")
			}
		})
	}
}
