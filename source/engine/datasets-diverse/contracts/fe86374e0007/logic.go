package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os")
func debugZone()string{return os.Getenv("SETTLEMENT_ZONE")}
func record(raw string)protogo.Response{return persist(raw)}
