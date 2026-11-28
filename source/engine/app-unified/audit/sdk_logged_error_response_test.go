package audit

import "testing"

func TestLoggedSDKErrorResponseProof(t *testing.T) {
	const header = `package p
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func store(value string)protogo.Response {
`
	const write = `sdk.Instance.PutState("k","f",value)`
	for _, tc := range []struct {
		name, body string
		bind       bool
	}{
		{"direct", `err:=` + write + `;if err!=nil{sdk.Instance.Log(err.Error())};return sdk.Success([]byte(value))`, true},
		{"if_initializer", `if err:=` + write + `;err!=nil{sdk.Instance.Log(err.Error())};return sdk.Success(nil)`, true},
		{"properly_rejects", `if err:=` + write + `;err!=nil{return sdk.Error(err.Error())};return sdk.Success(nil)`, false},
		{"other_condition", `err:=` + write + `;if err==nil{sdk.Instance.Log(err.Error())};return sdk.Success(nil)`, false},
		{"extra_record", `err:=` + write + `;if err!=nil{sdk.Instance.Log(err.Error());sdk.Instance.Log(value)};return sdk.Success(nil)`, false},
		{"unbound_log_arg", `if err:=` + write + `;err!=nil{sdk.Instance.Log(value)};return sdk.Success(nil)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := flowSnapshot211(t, map[string]string{"p.go": header + tc.body + "\n}\n"})
			s.semanticGuards218 = true
			f := flowFinding211(t, s, "p.go", write, "CM-G04")
			p := bindLoggedStateError(s, f)
			if (p != nil) != tc.bind {
				t.Fatal("wrong source proof presence")
			}
			if p != nil && (p.Method != "PutState" || ValidateEvidence(s, p.Log) != nil || p.Error.Start >= p.Success.Start) {
				t.Fatal("bad bound source spans")
			}
			f.Reason = "随后无条件返回 Success。"
			f.Preconditions = "源码不能确定是否持久化。"
			failures := loggedStateErrorFailures(s, f, "")
			if (len(failures) == 1) != tc.bind {
				t.Fatal("wrong claim disposition", failures)
			}
			if p == nil {
				return
			}
			f.Reason = "在 Error() 和 Log 正常返回时，控制流可继续到 Success。"
			if len(loggedStateErrorFailures(s, f, "")) != 0 {
				t.Fatal("safe condition rejected")
			}
			f.Reason = "随后无条件返回 Success。持久化未成功。"
			if len(loggedStateErrorFailures(s, f, "")) != 2 {
				t.Fatal("source and state claims need separate reasoning")
			}
		})
	}
}
