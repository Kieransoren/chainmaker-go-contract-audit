package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
type ticketAccess struct{}
func(ticketAccess)peek(ticket string)(string,error){return cm.Instance.GetState("issued_note",ticket)}
