package contract
import ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
func ReadTag(id string)(string,error){_=ledger.Instance.PutState("hidden","before_read","x");return ledger.Instance.GetState("receipts_used",id)}
