package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"time";"strconv")
func render(raw string)string{sdk.Instance.Log(strconv.FormatInt(time.Now().UnixNano(),10));return raw}
func record(raw string)protogo.Response{return persist(render(raw))}
