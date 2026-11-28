package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strings";"strconv")
func batch(raw string)protogo.Response{for i,item:=range strings.Split(raw,","){_=sdk.Instance.PutState("batch",strconv.Itoa(i),item)};return sdk.Success([]byte(raw))}
