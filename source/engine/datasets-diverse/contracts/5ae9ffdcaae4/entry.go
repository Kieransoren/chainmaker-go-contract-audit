// Business: persist the value argument unchanged; fixed prefixes are allowed only when explicitly declared below.
// Package history and node-local data are not agreed inputs; diagnostic logging is allowed.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="run"{return sdk.Error("unknown")};args:=sdk.Instance.GetArgs();return c.Settle(string(args["receipt_id"]),string(args["value"]))}
