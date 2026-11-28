// Business: commit stores and returns the exact submitted value on the
// source SDK-success path. Value is an opaque UTF-8 string: preserve empty,
// whitespace, Unicode and decimal-looking strings, including "0009". Never
// trim or parse value. State and response must not depend on machine environment.
// Propagate SDK write errors as errors. An SDK error makes no promise about
// state application, transaction commitment or rollback. Access is public.
// Reject malformed JSON and unknown methods before writes.
package contract
import("encoding/json";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
type message struct{Value string `json:"value"`}
func(*Contract)InvokeContract(method string)protogo.Response{
 if method!="commit"{return sdk.Error("unknown method")};var m message
 if err:=json.Unmarshal(sdk.Instance.GetArgs()["payload"],&m);err!=nil{return sdk.Error("invalid envelope")}
 return commit(m.Value)
}
