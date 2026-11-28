package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"os")
func feeLabel()string{if os.Getenv("SETTLEMENT_ZONE")=="north"{return "fee-A|"};return "fee-B|"}
func record(raw string)protogo.Response{return persist(feeLabel()+raw)}
