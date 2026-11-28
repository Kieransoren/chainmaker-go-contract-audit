// Business: reject a repeated receipt ID before all state writes; preserve settlement value and every read/write error.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="run"{return sdk.Error("unknown")};args:=sdk.Instance.GetArgs();return c.Settle(string(args["receipt_id"]),string(args["value"]))}
