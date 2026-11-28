package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os";"log")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
func persist(raw string)protogo.Response{log.Print(os.Getenv("AUDIT_RECEIPT_ZONE"));value:=raw;if err:=writeValue(value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
