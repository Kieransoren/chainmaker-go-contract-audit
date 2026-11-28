// Declared business behavior: Only exact SDK sender organization Realm7 may put. Caller lookup failure must reject before any write. Store and return exactly the current body, including empty. Propagate SDK errors. No failed-call atomicity guarantee is declared.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="put"{return cm.Error("unknown method")};return submitApproval(string(cm.Instance.GetArgs()["body"]))}
