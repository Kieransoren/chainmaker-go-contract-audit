package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strconv")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
func persist(raw string)protogo.Response{parsed,err:=strconv.ParseInt(raw,10,64);if err!=nil{return sdk.Error(err.Error())};narrowed:=int8(parsed);if narrowed<1||narrowed>90{return sdk.Error("range")};value:=strconv.Itoa(int(narrowed));if err:=writeValue(value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
