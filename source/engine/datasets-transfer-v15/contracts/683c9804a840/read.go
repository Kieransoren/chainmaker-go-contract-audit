package contract
import ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
func ReadTag(id string)(string,error){return ledger.Instance.GetState("receipts_used","constant")}
