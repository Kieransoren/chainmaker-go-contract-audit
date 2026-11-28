package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strconv")
func parseCredits(raw string)(int64,error){return strconv.ParseInt(raw,10,64)}
func record(raw string)protogo.Response{n,err:=parseCredits(raw);if err!=nil{return sdk.Error("invalid credits")};if n<1 || n>120{return sdk.Error("credits outside policy")};compact:=int8(n);return save(strconv.FormatInt(int64(compact),10))}
