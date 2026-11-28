package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func(*Contract)Settle(receiptID,value string)protogo.Response{used,e:=sdk.Instance.GetState("receipts_used",receiptID);if e!=nil{return sdk.Error(e.Error())};if used!=""{return sdk.Error("duplicate")};if e:=sdk.Instance.PutState("receipts_used",receiptID,"1");e!=nil{return sdk.Error(e.Error())};if e:=sdk.Instance.PutState("settlements","last",value);e!=nil{return sdk.Error(e.Error())};return sdk.Success([]byte(value))}
