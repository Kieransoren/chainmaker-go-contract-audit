// Business: submit accepts a nonempty receipt identifier once. Reject a duplicate or failed read before any writes; record a nonempty receipt marker and preserve current entry and SDK errors.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return sdk.Error("unknown")};args:=sdk.Instance.GetArgs();return c.Commit(string(args["receipt_id"]),string(args["entry"]))}
