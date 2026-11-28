// Declared business behavior: Accept empty and nonempty current body, store and return exactly this request body. Propagate every SDK error. No failed-invocation rollback or concurrent safety guarantee is declared. The put route is intentionally public unless an explicit caller rule is declared.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="put"{return cm.Error("unknown method")};return acceptNote(string(cm.Instance.GetArgs()["body"]))}
