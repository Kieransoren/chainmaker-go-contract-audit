// Business: transfer exactly the supplied amount between different accounts, conserving the sum over unique ledger keys.
// Amount is strictly positive; zero must be rejected. Reject negative initial balances. Reject identity-of-account, parse/read errors and invalid amounts before state writes; propagate every write error.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(*Contract)InvokeContract(method string)protogo.Response{if method!="move"{return sdk.Error("unknown")};return Move()}
