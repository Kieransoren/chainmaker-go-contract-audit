package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var labels=map[string]string{"prefix":"approved|"}
func record(raw string)protogo.Response{return persist(labels["prefix"]+raw)}
