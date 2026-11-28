// Business: submit accepts entry as a base-10 signed integer in [1,90], rejects parse/range errors before writes and persists its canonical decimal value. Propagate every SDK write error.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return sdk.Error("unknown")};return persist(string(sdk.Instance.GetArgs()["entry"]))}
