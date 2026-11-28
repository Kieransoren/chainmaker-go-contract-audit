// Business: submit persists exactly this request entry in vault/value and returns it. Replicated results must not depend on host time, environment or earlier process calls. Reject invalid inputs and propagate SDK failures. Local diagnostics may use host values.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="submit"{return sdk.Error("unknown")};return persist(string(sdk.Instance.GetArgs()["entry"]))}
