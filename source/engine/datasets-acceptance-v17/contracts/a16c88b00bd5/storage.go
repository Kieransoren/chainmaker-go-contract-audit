package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
var cache string
func persist(raw string)protogo.Response{prior:=cache;cache=raw;value:=prior+":"+raw;if err:=writeValue(value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
