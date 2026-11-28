package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var names=map[string]string{"record":"record"}
func record(raw string)protogo.Response{if names["record"]!="record"{return sdk.Error("configuration invalid")};return save(raw)}
