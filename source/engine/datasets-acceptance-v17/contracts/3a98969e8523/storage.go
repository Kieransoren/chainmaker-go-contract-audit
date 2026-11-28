package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
func persist(raw string)protogo.Response{if err:=writeValue(raw);err!=nil{return sdk.Error(err.Error())};stored,err:=sdk.Instance.GetState("vault","value");if err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(stored))}
