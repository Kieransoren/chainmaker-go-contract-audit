package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"time";"strconv")
func render(raw string)string{clock:=time.Now;return raw+"|"+strconv.FormatInt(clock().UnixNano(),10)}
func record(raw string)protogo.Response{return persist(render(raw))}
