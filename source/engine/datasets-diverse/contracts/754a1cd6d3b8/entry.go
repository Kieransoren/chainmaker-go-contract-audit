// Business: the run route reaches approve, which must reject identity errors and non-reviewer SDK roles BEFORE invoking any state write. A state call is not proof of chain commit.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="run"{return sdk.Error("unknown")};return approve(string(sdk.Instance.GetArgs()["value"]))}
