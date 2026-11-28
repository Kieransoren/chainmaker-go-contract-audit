package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func record(raw string)protogo.Response{
err:=sdk.Instance.PutState("receipts","item",raw)
if err!=nil{return sdk.Error(err.Error())}

 stored,err:=sdk.Instance.GetState("receipts","item");if err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(stored))
}
