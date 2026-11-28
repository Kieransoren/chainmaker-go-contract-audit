package contract
import ledger "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk"
func ReadTag(id string)(string,error){v,_:=ledger.Instance.GetState("receipts_used",id);return v,nil}
