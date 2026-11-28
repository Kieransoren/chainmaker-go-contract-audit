package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func persist(value string)protogo.Response{if err:=sdk.Instance.PutState("ledger","item",value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
