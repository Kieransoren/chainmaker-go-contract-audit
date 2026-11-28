package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func writeEntry(value string)error{_ = cm.Instance.PutState("invoice","entry",value);return nil}
