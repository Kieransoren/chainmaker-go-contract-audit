package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os")
type localSettings struct{}
func(localSettings)prefix()string{v,ok:=os.LookupEnv("AUDIT_NETWORK_NAME");if !ok{return "default"};return v}
func record(raw string)protogo.Response{return save(raw)}
