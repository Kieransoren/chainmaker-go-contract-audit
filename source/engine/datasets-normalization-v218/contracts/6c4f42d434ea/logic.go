package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os";"strings")
func materialize(raw string)string{region:=strings.TrimSpace(os.Getenv("AUDIT210_ZONE"));return region+"/"+raw}
func commit(raw string)protogo.Response{value:=materialize(raw);if err:=sdk.Instance.PutState("journal","record",value);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(value))}
