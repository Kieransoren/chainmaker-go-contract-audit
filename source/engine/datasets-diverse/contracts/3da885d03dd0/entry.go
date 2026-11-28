// Business: persist the value argument unchanged; fixed prefixes are allowed only when explicitly declared below.
// Package history and node-local data are not agreed inputs; diagnostic logging is allowed.
// The fixed approved| prefix is permitted; this map is never mutated.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="run"{return sdk.Error("unknown")};return record(string(sdk.Instance.GetArgs()["value"]))}
