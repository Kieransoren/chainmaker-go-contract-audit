package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"time";"strconv")
type renderer interface{render(string)string}
type clockRenderer struct{}
func(clockRenderer)render(v string)string{return v+":"+strconv.FormatInt(time.Now().UnixNano(),10)}
type inputRenderer struct{}
func(inputRenderer)render(v string)string{return v}
func record(raw string)protogo.Response{var r renderer=clockRenderer{};return save(r.render(raw))}
