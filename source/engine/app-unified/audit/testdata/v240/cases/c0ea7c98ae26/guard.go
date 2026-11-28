package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"fmt")
func requireRealm()error{realm,problem:=cm.Instance.GetSenderOrgId();if problem!=nil{return problem};if realm!="Realm7"{return fmt.Errorf("realm rejected")};return nil}
