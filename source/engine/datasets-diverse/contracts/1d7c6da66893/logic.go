package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strings";"strconv")
func batch(raw string)protogo.Response{for i,item:=range strings.Split(raw,","){if e:=sdk.Instance.PutState("batch",strconv.Itoa(i),item);e!=nil{return sdk.Error(e.Error())}};return sdk.Success([]byte(raw))}
