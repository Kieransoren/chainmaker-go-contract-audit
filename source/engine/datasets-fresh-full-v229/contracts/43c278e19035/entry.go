// Declared business behavior: Accept base-10 signed64 integers only in [400,90000]. Persist and return the canonical decimal value of this input without changing its numeric value. Propagate parse and SDK errors. No failed-call rollback guarantee is declared.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="put"{return cm.Error("unknown method")};return acceptNote(string(cm.Instance.GetArgs()["body"]))}
