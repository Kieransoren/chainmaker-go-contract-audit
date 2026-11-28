// Business: deposits accept decimal amounts in the inclusive policy range; preserve the original amount.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="run"{return sdk.Error("unknown")};return deposit(string(sdk.Instance.GetArgs()["value"]))}
