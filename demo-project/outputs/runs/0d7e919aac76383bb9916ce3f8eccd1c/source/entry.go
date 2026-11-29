// SPDX-License-Identifier: MIT
package contract
import(chain "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"; "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InitContract()protogo.Response{return chain.Success(nil)}
func(c *Contract)UpgradeContract()protogo.Response{return chain.Success(nil)}
func(c *Contract)InvokeContract(method string)protogo.Response{switch method{case "record":return execute(chain.Instance.GetArgs());default:return chain.Error("method")}}
