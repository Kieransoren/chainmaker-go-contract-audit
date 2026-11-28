// Declared business behavior: Store the request payload, then read and return that state. Propagate both SDK write and read errors, including errors returned by receiver-method helpers. Empty payloads are accepted. No SDK concurrency or rollback guarantee is supplied.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return cm.Error("unknown")};return c.commit(string(cm.Instance.GetArgs()["payload"]))}
