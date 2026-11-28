package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func persistNote(value string)error{_=cm.Instance.PutState("notes","latest",value);return nil}
