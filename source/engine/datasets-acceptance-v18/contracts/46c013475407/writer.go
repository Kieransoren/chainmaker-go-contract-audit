package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk")
func(c *Contract)writeEntry(value string)error{return cm.Instance.PutState("invoice","entry",value)}
