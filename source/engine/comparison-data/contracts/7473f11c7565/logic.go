package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var previous string
func record(raw string)protogo.Response{value:=previous+"|"+raw;previous=raw;return save(value)}
