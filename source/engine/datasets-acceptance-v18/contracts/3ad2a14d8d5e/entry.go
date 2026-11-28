// Declared business behavior: Store and return exactly this request payload, including empty strings. Propagate every SDK write error through helper and caller. No SDK concurrency or rollback guarantee is supplied.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return cm.Error("unknown")};return commit(string(cm.Instance.GetArgs()["payload"]))}
