// Declared business behavior: Store and return exactly a literal slash followed by this request payload. Empty payloads are accepted. Propagate SDK failures. The result of a sequential call must not depend on earlier process calls; this declaration makes no SDK concurrency or rollback guarantee.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return cm.Error("unknown")};return commit(string(cm.Instance.GetArgs()["payload"]))}
