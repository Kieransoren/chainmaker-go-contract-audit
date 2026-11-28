package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var previousReceipt string
func record(raw string)protogo.Response{value:=previousReceipt+"|"+raw;previousReceipt=raw;return persist(value)}
